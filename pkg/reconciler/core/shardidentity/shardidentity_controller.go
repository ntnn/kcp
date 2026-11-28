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

// Package shardidentity publishes which platform keys a shard accepts
// and reports shards that accept others.
package shardidentity

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/klog/v2"

	"github.com/kcp-dev/logicalcluster/v3"
	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	kcpclientset "github.com/kcp-dev/sdk/client/clientset/versioned/cluster"
	corev1alpha1informers "github.com/kcp-dev/sdk/client/informers/externalversions/core/v1alpha1"

	configshard "github.com/kcp-dev/kcp/config/shard"
	"github.com/kcp-dev/kcp/pkg/logging"
)

const (
	// ControllerName is the name of the controller.
	ControllerName = "kcp-shard-identity"

	// retryDelay is the wait before the Shard object of this shard is looked for again.
	retryDelay = 5 * time.Second

	// queueKey is the only key ever enqueued: the controller writes one Shard, its own.
	queueKey = "publish"
)

// NewController returns a controller that publishes the digest of the platform keys of this shard
// on its own Shard object, and sets the PlatformKeysInSync condition there
// from what the other shards publish.
func NewController(
	shardName string,
	platformKeysDigest string,
	kcpClusterClient kcpclientset.ClusterInterface,
	globalShardInformer corev1alpha1informers.ShardClusterInformer,
) *Controller {
	c := &Controller{
		queue: workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.DefaultTypedControllerRateLimiter[string](),
			workqueue.TypedRateLimitingQueueConfig[string]{
				Name: ControllerName,
			},
		),
		shardName:          shardName,
		platformKeysDigest: platformKeysDigest,
		getShard: func(ctx context.Context) (*corev1alpha1.Shard, error) {
			return kcpClusterClient.Cluster(configshard.SystemShardCluster.Path()).CoreV1alpha1().Shards().Get(ctx, shardName, metav1.GetOptions{})
		},
		updateShard: func(ctx context.Context, shard *corev1alpha1.Shard) (*corev1alpha1.Shard, error) {
			return kcpClusterClient.Cluster(configshard.SystemShardCluster.Path()).CoreV1alpha1().Shards().Update(ctx, shard, metav1.UpdateOptions{})
		},
		updateShardStatus: func(ctx context.Context, shard *corev1alpha1.Shard) error {
			_, err := kcpClusterClient.Cluster(configshard.SystemShardCluster.Path()).CoreV1alpha1().Shards().UpdateStatus(ctx, shard, metav1.UpdateOptions{})
			return err
		},
		listGlobalShards: func() ([]*corev1alpha1.Shard, error) {
			return globalShardInformer.Lister().List(labels.Everything())
		},
	}

	_, _ = globalShardInformer.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { c.queue.Add(queueKey) },
		UpdateFunc: func(_, _ any) { c.queue.Add(queueKey) },
		DeleteFunc: func(any) { c.queue.Add(queueKey) },
	})

	return c
}

// Controller publishes the platform keys digest of this shard and compares it with the other shards.
type Controller struct {
	queue workqueue.TypedRateLimitingInterface[string]

	shardName          string
	platformKeysDigest string

	getShard          func(ctx context.Context) (*corev1alpha1.Shard, error)
	updateShard       func(ctx context.Context, shard *corev1alpha1.Shard) (*corev1alpha1.Shard, error)
	updateShardStatus func(ctx context.Context, shard *corev1alpha1.Shard) error
	listGlobalShards  func() ([]*corev1alpha1.Shard, error)
}

// Start runs the controller until ctx is done.
func (c *Controller) Start(ctx context.Context, numThreads int) {
	defer utilruntime.HandleCrash()
	defer c.queue.ShutDown()

	logger := logging.WithReconciler(klog.FromContext(ctx), ControllerName)
	ctx = klog.NewContext(ctx, logger)
	logger.Info("Starting controller")
	defer logger.Info("Shutting down controller")

	// Publish even when no Shard event ever fires.
	c.queue.Add(queueKey)

	for range numThreads {
		go wait.UntilWithContext(ctx, c.startWorker, time.Second)
	}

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
	logger := klog.FromContext(ctx)

	shard, err := c.getShard(ctx)
	if err != nil {
		if apierrors.IsNotFound(err) {
			// The shard has not registered its own Shard object yet.
			c.queue.AddAfter(queueKey, retryDelay)
			return nil
		}
		return err
	}

	if shard.Annotations[identityv1alpha1.PlatformKeysDigestAnnotation] != c.platformKeysDigest {
		if shard.Annotations == nil {
			shard.Annotations = map[string]string{}
		}
		shard.Annotations[identityv1alpha1.PlatformKeysDigestAnnotation] = c.platformKeysDigest
		logger.V(2).Info("publishing platform keys digest", "shard", c.shardName, "digest", c.platformKeysDigest)
		if shard, err = c.updateShard(ctx, shard); err != nil {
			return err
		}
	}

	others, err := c.listGlobalShards()
	if err != nil {
		return err
	}
	before := conditions.Get(shard, identityv1alpha1.PlatformKeysInSync).DeepCopy()
	if differing := differingShards(c.shardName, c.platformKeysDigest, others); len(differing) > 0 {
		conditions.MarkFalse(
			shard,
			identityv1alpha1.PlatformKeysInSync,
			identityv1alpha1.PlatformKeysDifferReason,
			conditionsv1alpha1.ConditionSeverityError,
			"Shards that accept other platform keys for API identities, or publish none: %s",
			strings.Join(differing, ", "),
		)
	} else {
		conditions.MarkTrue(shard, identityv1alpha1.PlatformKeysInSync)
	}
	after := conditions.Get(shard, identityv1alpha1.PlatformKeysInSync)
	if before != nil && before.Status == after.Status && before.Reason == after.Reason && before.Message == after.Message {
		return nil
	}
	return c.updateShardStatus(ctx, shard)
}

// differingShards returns the names of the shards, other than the one named,
// that do not publish the digest. They are sorted.
// Only the Shard objects the shards own themselves count.
func differingShards(shardName, digest string, shards []*corev1alpha1.Shard) []string {
	var differing []string
	for _, shard := range shards {
		if shard.Name == shardName || logicalcluster.From(shard) != configshard.SystemShardCluster {
			continue
		}
		if shard.Annotations[identityv1alpha1.PlatformKeysDigestAnnotation] != digest {
			differing = append(differing, shard.Name)
		}
	}
	slices.Sort(differing)
	return slices.Compact(differing)
}
