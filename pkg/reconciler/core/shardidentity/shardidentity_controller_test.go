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

package shardidentity

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/workqueue"

	"github.com/kcp-dev/logicalcluster/v3"
	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"

	configshard "github.com/kcp-dev/kcp/config/shard"
)

func shardWith(name, cluster, digest string) *corev1alpha1.Shard {
	shard := &corev1alpha1.Shard{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Annotations: map[string]string{logicalcluster.AnnotationKey: cluster},
		},
	}
	if digest != "" {
		shard.Annotations[identityv1alpha1.PlatformKeysDigestAnnotation] = digest
	}
	return shard
}

func TestProcess(t *testing.T) {
	t.Parallel()

	owned := configshard.SystemShardCluster.String()
	inSync := conditionsv1alpha1.Conditions{{
		Type:   identityv1alpha1.PlatformKeysInSync,
		Status: corev1.ConditionTrue,
	}}

	cases := map[string]struct {
		own    *corev1alpha1.Shard
		others []*corev1alpha1.Shard

		wantUpdate       bool
		wantStatusUpdate bool
		wantStatus       corev1.ConditionStatus
		wantMessage      string
	}{
		"a new shard publishes its digest and is in sync alone": {
			own:              shardWith("alpha", owned, ""),
			wantUpdate:       true,
			wantStatusUpdate: true,
			wantStatus:       corev1.ConditionTrue,
		},
		"a digest of other keys is replaced": {
			own:              shardWith("alpha", owned, "old"),
			wantUpdate:       true,
			wantStatusUpdate: true,
			wantStatus:       corev1.ConditionTrue,
		},
		"shards with the same digest are in sync": {
			own:              shardWith("alpha", owned, "digest"),
			others:           []*corev1alpha1.Shard{shardWith("alpha", owned, "digest"), shardWith("beta", owned, "digest")},
			wantStatusUpdate: true,
			wantStatus:       corev1.ConditionTrue,
		},
		"F13: shards with another digest are reported": {
			own: shardWith("alpha", owned, "digest"),
			others: []*corev1alpha1.Shard{
				shardWith("gamma", owned, "other"),
				shardWith("beta", owned, "digest"),
				shardWith("delta", owned, "another"),
			},
			wantStatusUpdate: true,
			wantStatus:       corev1.ConditionFalse,
			wantMessage:      "delta, gamma",
		},
		"a shard that publishes no digest is reported": {
			own:              shardWith("alpha", owned, "digest"),
			others:           []*corev1alpha1.Shard{shardWith("beta", owned, "")},
			wantStatusUpdate: true,
			wantStatus:       corev1.ConditionFalse,
			wantMessage:      "beta",
		},
		"a Shard object no shard owns does not count": {
			own:              shardWith("alpha", owned, "digest"),
			others:           []*corev1alpha1.Shard{shardWith("beta", "root", "other")},
			wantStatusUpdate: true,
			wantStatus:       corev1.ConditionTrue,
		},
		"nothing is written when nothing changed": {
			own: func() *corev1alpha1.Shard {
				shard := shardWith("alpha", owned, "digest")
				shard.Status.Conditions = inSync
				return shard
			}(),
			wantStatus: corev1.ConditionTrue,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			var updates, statusUpdates int
			c := &Controller{
				shardName:          "alpha",
				platformKeysDigest: "digest",
				getShard: func(context.Context) (*corev1alpha1.Shard, error) {
					return cas.own.DeepCopy(), nil
				},
				updateShard: func(_ context.Context, shard *corev1alpha1.Shard) (*corev1alpha1.Shard, error) {
					updates++
					assert.Equal(t, "digest", shard.Annotations[identityv1alpha1.PlatformKeysDigestAnnotation])
					return shard, nil
				},
				updateShardStatus: func(_ context.Context, shard *corev1alpha1.Shard) error {
					statusUpdates++
					condition := conditions.Get(shard, identityv1alpha1.PlatformKeysInSync)
					require.NotNil(t, condition)
					assert.Equal(t, cas.wantStatus, condition.Status)
					if cas.wantMessage != "" {
						assert.Equal(t, identityv1alpha1.PlatformKeysDifferReason, condition.Reason)
						assert.Contains(t, condition.Message, cas.wantMessage)
					}
					return nil
				},
				listGlobalShards: func() ([]*corev1alpha1.Shard, error) {
					return cas.others, nil
				},
			}

			require.NoError(t, c.process(t.Context()))
			assert.Equal(t, cas.wantUpdate, updates == 1, "updates: %d", updates)
			assert.Equal(t, cas.wantStatusUpdate, statusUpdates == 1, "status updates: %d", statusUpdates)
		})
	}
}

func TestProcess_noShardYet(t *testing.T) {
	t.Parallel()

	c := &Controller{
		queue: workqueue.NewTypedRateLimitingQueueWithConfig(
			workqueue.DefaultTypedControllerRateLimiter[string](),
			workqueue.TypedRateLimitingQueueConfig[string]{Name: ControllerName},
		),
		shardName: "alpha",
		getShard: func(context.Context) (*corev1alpha1.Shard, error) {
			return nil, apierrors.NewNotFound(corev1alpha1.Resource("shards"), "alpha")
		},
	}
	t.Cleanup(c.queue.ShutDown)

	require.NoError(t, c.process(t.Context()), "the Shard is looked for again later")
}
