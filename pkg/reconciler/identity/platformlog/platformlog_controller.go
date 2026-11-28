/*
Copyright 2026 The kcp Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package platformlog

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/klog/v2"

	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	"github.com/kcp-dev/sdk/identity"

	"github.com/kcp-dev/kcp/pkg/logging"
)

const (
	// ControllerName is the name of the controller in logs and metrics.
	ControllerName = "kcp-identity-platform-log"

	// retryDelay is how long the controller waits for the Shard object of its shard to appear.
	retryDelay = 5 * time.Second

	// queueKey is the only key ever enqueued: the controller publishes on one Shard, its own.
	queueKey = "publish"
)

// Options configures the Controller.
// Expects functions rather than discrete types to write tests without mocking.
type Options struct {
	// ShardName is the name of the shard the controller runs on.
	ShardName string
	// GetShard returns the Shard object of this shard, the one this shard owns.
	GetShard func(ctx context.Context) (*corev1alpha1.Shard, error)
	// UpdateShardStatus stores the status of the Shard object of this shard.
	UpdateShardStatus func(ctx context.Context, shard *corev1alpha1.Shard) error
	// ListShards returns the Shard objects of all shards as the cache server has them.
	ListShards func() ([]*corev1alpha1.Shard, error)
	// Platform returns the platform log this shard uses.
	Platform func() identity.Platform
	// PlatformErr tells why the shard refuses its platform log file, nil if it does not.
	PlatformErr func() error
}

func (opts *Options) validate() error {
	switch {
	case opts.ShardName == "":
		return errors.New("missing ShardName")
	case opts.GetShard == nil:
		return errors.New("missing GetShard")
	case opts.UpdateShardStatus == nil:
		return errors.New("missing UpdateShardStatus")
	case opts.ListShards == nil:
		return errors.New("missing ListShards")
	case opts.Platform == nil:
		return errors.New("missing Platform")
	case opts.PlatformErr == nil:
		return errors.New("missing PlatformErr")
	default:
		return nil
	}
}

// Controller publishes the head of the platform log of its shard and reports
// when the platform logs of the shards diverge.
type Controller struct {
	opts  Options
	queue workqueue.TypedRateLimitingInterface[string]
}

// NewController returns the controller. Enqueue must be called whenever the platform
// log of the shard or the Shard object of any shard changes.
func NewController(opts Options) (*Controller, error) {
	if err := opts.validate(); err != nil {
		return nil, fmt.Errorf("invalid identity platform log controller options: %w", err)
	}
	return &Controller{
		opts: opts,
		queue: workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.DefaultTypedControllerRateLimiter[string](),
			workqueue.TypedRateLimitingQueueConfig[string]{Name: ControllerName},
		),
	}, nil
}

// Enqueue asks the controller to publish and compare again.
func (c *Controller) Enqueue() {
	c.queue.Add(queueKey)
}

// Start runs the controller until ctx is done.
func (c *Controller) Start(ctx context.Context) {
	defer utilruntime.HandleCrash()
	defer c.queue.ShutDown()

	logger := logging.WithReconciler(klog.FromContext(ctx), ControllerName)
	ctx = klog.NewContext(ctx, logger)
	logger.Info("Starting controller")
	defer logger.Info("Shutting down controller")

	// Publish once even if nothing ever changes.
	c.Enqueue()
	go wait.UntilWithContext(ctx, c.startWorker, time.Second)

	<-ctx.Done()
}

func (c *Controller) startWorker(ctx context.Context) {
	for c.processNextWorkItem(ctx) {
	}
}

func (c *Controller) processNextWorkItem(ctx context.Context) bool {
	key, quit := c.queue.Get()
	if quit {
		return false
	}
	defer c.queue.Done(key)

	if err := c.process(ctx); err != nil {
		utilruntime.HandleError(fmt.Errorf("%q controller failed to sync %q, err: %w", ControllerName, key, err))
		c.queue.AddRateLimited(key)
		return true
	}
	c.queue.Forget(key)
	return true
}

func (c *Controller) process(ctx context.Context) error {
	shard, err := c.opts.GetShard(ctx)
	if apierrors.IsNotFound(err) {
		// The shard has not registered its own Shard object yet.
		c.queue.AddAfter(queueKey, retryDelay)
		return nil
	}
	if err != nil {
		return err
	}
	others, err := c.opts.ListShards()
	if err != nil {
		return err
	}

	updated := shard.DeepCopy()
	publish(updated, c.opts.ShardName, others, c.opts.Platform(), c.opts.PlatformErr())
	if equality.Semantic.DeepEqual(shard.Status, updated.Status) {
		return nil
	}
	klog.FromContext(ctx).V(2).Info("updating the platform log head in the Shard status", "shard", c.opts.ShardName)
	return c.opts.UpdateShardStatus(ctx, updated)
}

// publish sets the head of the platform log and the IdentityPlatformLogConsistent
// condition in the status of the Shard object of the shard named name.
func publish(shard *corev1alpha1.Shard, name string, others []*corev1alpha1.Shard, platform identity.Platform, platformErr error) {
	shard.Status.IdentityPlatformLog = nil
	if platform.Head != "" {
		shard.Status.IdentityPlatformLog = &corev1alpha1.IdentityPlatformLogStatus{
			Sequence: platform.Sequence,
			Digest:   platform.Head,
			Forked:   platform.Forked,
		}
	}

	diverged := divergedFrom(name, others, platform)
	switch {
	case platformErr != nil:
		conditions.MarkFalse(shard, corev1alpha1.ShardIdentityPlatformLogConsistent,
			corev1alpha1.ShardIdentityPlatformLogRefusedReason, conditionsv1alpha1.ConditionSeverityError,
			"The shard keeps the platform log it has in use: %v", platformErr)
	case platform.Forked:
		conditions.MarkFalse(shard, corev1alpha1.ShardIdentityPlatformLogConsistent,
			corev1alpha1.ShardIdentityPlatformLogForkedReason, conditionsv1alpha1.ConditionSeverityError,
			"The platform log file holds competing events after position %d. Nothing sealed at or after them is applied.", platform.Sequence)
	case len(diverged) > 0:
		conditions.MarkFalse(shard, corev1alpha1.ShardIdentityPlatformLogConsistent,
			corev1alpha1.ShardIdentityPlatformLogDivergedReason, conditionsv1alpha1.ConditionSeverityError,
			"The platform log of this shard has another event than that of shard(s) %s at a position both have. The platform log files of all shards must be prefixes of one another.",
			strings.Join(diverged, ", "))
	default:
		conditions.MarkTrue(shard, corev1alpha1.ShardIdentityPlatformLogConsistent)
	}
}

// divergedFrom returns the names of the shards whose published platform log head is
// at a position the platform log of the shard named name has, with another event.
// A shard with a longer log is not looked at: that shard compares itself with this one.
func divergedFrom(name string, others []*corev1alpha1.Shard, platform identity.Platform) []string {
	var diverged []string
	for _, other := range others {
		head := other.Status.IdentityPlatformLog
		if other.Name == name || head == nil || head.Sequence > platform.Sequence {
			continue
		}
		// A shard without a log has a prefix of every log.
		if platform.Head != "" && !platform.Contains(head.Sequence, head.Digest) {
			diverged = append(diverged, other.Name)
		}
	}
	slices.Sort(diverged)
	return diverged
}
