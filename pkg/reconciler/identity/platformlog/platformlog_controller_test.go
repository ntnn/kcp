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
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	"github.com/kcp-dev/sdk/identity"
)

// platformLog is a platform log the test extends and forks.
type platformLog struct {
	events []identity.Event
	next   ed25519.PrivateKey
}

func newPlatformLog(t *testing.T) *platformLog {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	nextPublic, next, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	inception, err := identity.Sign(identity.Event{Inception: &identity.Inception{
		Version:        identity.FormatVersion,
		Algorithm:      identity.AlgorithmEd25519SHA256,
		PublicKey:      public,
		NextKeyDigests: []string{identity.KeyDigest(nextPublic)},
	}}, private)
	require.NoError(t, err)
	return &platformLog{
		events: []identity.Event{inception},
		next:   next,
	}
}

// rotation returns the next event of the log without adding it:
// two calls give two competing events.
func (log *platformLog) rotation(t *testing.T) (identity.Event, ed25519.PrivateKey) {
	t.Helper()
	previous, err := identity.Digest(log.events[len(log.events)-1])
	require.NoError(t, err)
	public, _ := log.next.Public().(ed25519.PublicKey)
	followingPublic, following, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	event, err := identity.Sign(identity.Event{Rotate: &identity.Rotate{
		Version:        identity.FormatVersion,
		Algorithm:      identity.AlgorithmEd25519SHA256,
		Sequence:       int64(len(log.events)),
		Previous:       previous,
		PublicKey:      public,
		NextKeyDigests: []string{identity.KeyDigest(followingPublic)},
	}}, log.next)
	require.NoError(t, err)
	return event, following
}

// fork returns a log that shares the events so far and grows on its own.
func (log *platformLog) fork() *platformLog {
	return &platformLog{
		events: append([]identity.Event{}, log.events...),
		next:   log.next,
	}
}

// rotate adds the next event to the log.
func (log *platformLog) rotate(t *testing.T) {
	t.Helper()
	event, following := log.rotation(t)
	log.events = append(log.events, event)
	log.next = following
}

// platform verifies the first count events, and fork as competing events after them.
func (log *platformLog) platform(t *testing.T, count int, fork ...identity.Event) identity.Platform {
	t.Helper()
	platform, err := identity.VerifyPlatform(identity.MergePlatform(identity.Log{
		Events: log.events[:count],
		Fork:   fork,
	}))
	require.NoError(t, err)
	return platform
}

// shardAt returns the Shard object of a shard that publishes the platform as its log.
func shardAt(name string, platform identity.Platform) *corev1alpha1.Shard {
	shard := &corev1alpha1.Shard{ObjectMeta: metav1.ObjectMeta{Name: name}}
	if platform.Head != "" {
		shard.Status.IdentityPlatformLog = &corev1alpha1.IdentityPlatformLogStatus{
			Sequence: platform.Sequence,
			Digest:   platform.Head,
			Forked:   platform.Forked,
		}
	}
	return shard
}

func TestPublish(t *testing.T) {
	t.Parallel()

	log := newPlatformLog(t)
	log.rotate(t)
	// branch shares the first two events with log and gets another third event.
	branch := log.fork()
	log.rotate(t)
	branch.rotate(t)
	other := newPlatformLog(t)
	competing, _ := log.rotation(t)
	alsoCompeting, _ := log.rotation(t)

	cases := map[string]struct {
		platform    identity.Platform
		platformErr error
		others      []*corev1alpha1.Shard
		published   bool
		reason      string
	}{
		"no platform log anywhere": {
			others: []*corev1alpha1.Shard{shardAt("shard-1", identity.Platform{})},
		},
		"the same platform log on every shard": {
			platform:  log.platform(t, 3),
			others:    []*corev1alpha1.Shard{shardAt("shard-1", log.platform(t, 3))},
			published: true,
		},
		// A8
		"another shard with a shorter file is a prefix": {
			platform:  log.platform(t, 3),
			others:    []*corev1alpha1.Shard{shardAt("shard-1", log.platform(t, 2)), shardAt("shard-2", identity.Platform{})},
			published: true,
		},
		"another shard with a longer file is not judged here": {
			platform:  log.platform(t, 2),
			others:    []*corev1alpha1.Shard{shardAt("shard-1", branch.platform(t, 3))},
			published: true,
		},
		"this shard without a file is a prefix of any": {
			others: []*corev1alpha1.Shard{shardAt("shard-1", other.platform(t, 1))},
		},
		// F21
		"another shard with another log": {
			platform:  log.platform(t, 3),
			others:    []*corev1alpha1.Shard{shardAt("shard-1", other.platform(t, 1)), shardAt("shard-2", log.platform(t, 3))},
			published: true,
			reason:    corev1alpha1.ShardIdentityPlatformLogDivergedReason,
		},
		"another shard with another event at the last position": {
			platform:  log.platform(t, 3),
			others:    []*corev1alpha1.Shard{shardAt("shard-1", branch.platform(t, 3))},
			published: true,
			reason:    corev1alpha1.ShardIdentityPlatformLogDivergedReason,
		},
		"the own Shard object among the shards is not compared": {
			platform:  log.platform(t, 3),
			others:    []*corev1alpha1.Shard{shardAt("root", other.platform(t, 1))},
			published: true,
		},
		// S14
		"a forked file": {
			platform:  log.platform(t, 3, competing, alsoCompeting),
			others:    []*corev1alpha1.Shard{shardAt("shard-1", other.platform(t, 1))},
			published: true,
			reason:    corev1alpha1.ShardIdentityPlatformLogForkedReason,
		},
		"a refused file": {
			platform:    log.platform(t, 3),
			platformErr: identity.ErrPlatformRollback,
			published:   true,
			reason:      corev1alpha1.ShardIdentityPlatformLogRefusedReason,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			shard := &corev1alpha1.Shard{ObjectMeta: metav1.ObjectMeta{Name: "root"}}
			publish(shard, "root", cas.others, cas.platform, cas.platformErr)

			if cas.published {
				require.NotNil(t, shard.Status.IdentityPlatformLog)
				assert.Equal(t, cas.platform.Sequence, shard.Status.IdentityPlatformLog.Sequence)
				assert.Equal(t, cas.platform.Head, shard.Status.IdentityPlatformLog.Digest)
				assert.Equal(t, cas.platform.Forked, shard.Status.IdentityPlatformLog.Forked)
			} else {
				assert.Nil(t, shard.Status.IdentityPlatformLog)
			}

			if cas.reason == "" {
				assert.True(t, conditions.IsTrue(shard, corev1alpha1.ShardIdentityPlatformLogConsistent))
				return
			}
			assert.Equal(t, cas.reason, conditions.GetReason(shard, corev1alpha1.ShardIdentityPlatformLogConsistent))
		})
	}
}

func TestController_process(t *testing.T) {
	t.Parallel()

	log := newPlatformLog(t)
	log.rotate(t)
	platform := log.platform(t, 2)
	failure := errors.New("update failed")

	cases := map[string]struct {
		shard      *corev1alpha1.Shard
		getErr     error
		updateErr  error
		wantUpdate bool
		wantErr    error
	}{
		"the head is published": {
			shard:      &corev1alpha1.Shard{ObjectMeta: metav1.ObjectMeta{Name: "root"}},
			wantUpdate: true,
		},
		"a published head is not written again": {
			shard: func() *corev1alpha1.Shard {
				shard := &corev1alpha1.Shard{ObjectMeta: metav1.ObjectMeta{Name: "root"}}
				publish(shard, "root", nil, platform, nil)
				return shard
			}(),
		},
		"the Shard object does not exist yet": {
			getErr: apierrors.NewNotFound(schema.GroupResource{Resource: "shards"}, "root"),
		},
		"a failed read is an error": {
			getErr:  failure,
			wantErr: failure,
		},
		"a failed update is an error": {
			shard:      &corev1alpha1.Shard{ObjectMeta: metav1.ObjectMeta{Name: "root"}},
			updateErr:  failure,
			wantUpdate: true,
			wantErr:    failure,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			var updated *corev1alpha1.Shard
			controller, err := NewController(Options{
				ShardName: "root",
				GetShard: func(context.Context) (*corev1alpha1.Shard, error) {
					return cas.shard, cas.getErr
				},
				UpdateShardStatus: func(_ context.Context, shard *corev1alpha1.Shard) error {
					updated = shard
					return cas.updateErr
				},
				ListShards: func() ([]*corev1alpha1.Shard, error) {
					return nil, nil
				},
				Platform:    func() identity.Platform { return platform },
				PlatformErr: func() error { return nil },
			})
			require.NoError(t, err)
			t.Cleanup(controller.queue.ShutDown)

			err = controller.process(t.Context())
			if cas.wantErr != nil {
				require.ErrorIs(t, err, cas.wantErr)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, cas.wantUpdate, updated != nil)
			if updated != nil {
				assert.Equal(t, platform.Head, updated.Status.IdentityPlatformLog.Digest)
				assert.Nil(t, cas.shard.Status.IdentityPlatformLog, "the object of the informer is not changed")
			}
		})
	}
}

func TestNewController(t *testing.T) {
	t.Parallel()

	complete := Options{
		ShardName:         "root",
		GetShard:          func(context.Context) (*corev1alpha1.Shard, error) { return nil, nil },
		UpdateShardStatus: func(context.Context, *corev1alpha1.Shard) error { return nil },
		ListShards:        func() ([]*corev1alpha1.Shard, error) { return nil, nil },
		Platform:          func() identity.Platform { return identity.Platform{} },
		PlatformErr:       func() error { return nil },
	}
	controller, err := NewController(complete)
	require.NoError(t, err)
	controller.queue.ShutDown()

	for title, strip := range map[string]func(*Options){
		"no ShardName":         func(opts *Options) { opts.ShardName = "" },
		"no GetShard":          func(opts *Options) { opts.GetShard = nil },
		"no UpdateShardStatus": func(opts *Options) { opts.UpdateShardStatus = nil },
		"no ListShards":        func(opts *Options) { opts.ListShards = nil },
		"no Platform":          func(opts *Options) { opts.Platform = nil },
		"no PlatformErr":       func(opts *Options) { opts.PlatformErr = nil },
	} {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			opts := complete
			strip(&opts)
			_, err := NewController(opts)
			require.Error(t, err)
		})
	}
}
