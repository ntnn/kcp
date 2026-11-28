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

package holder

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/identity"
)

// A3: a consumer of a holder that was removed keeps following the log,
// so that the log from before the removal is refused later.
func TestFollowPin(t *testing.T) {
	t.Parallel()

	export := &apisv1alpha2.APIExport{ObjectMeta: metav1.ObjectMeta{
		Name:        "widgets",
		Annotations: map[string]string{logicalcluster.AnnotationKey: "provider"},
	}}
	members := []identity.HolderReference{ForAPIExport(export).Reference()}

	// A log of three events; the last one names nobody the consumer follows.
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	inception := identity.Event{Inception: &identity.Inception{
		Version:   identity.FormatVersion,
		Algorithm: identity.AlgorithmEd25519SHA256,
		PublicKey: public,
		Members:   members,
	}}
	const count = 3
	events := make([]identity.Event, 0, count)
	for position := range count {
		nextPublic, next, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		event := inception
		if position == 0 {
			event.Inception.NextKeyDigests = []string{identity.KeyDigest(nextPublic)}
		} else {
			previous, err := identity.Digest(events[position-1])
			require.NoError(t, err)
			event = identity.Event{Rotate: &identity.Rotate{
				Version:        identity.FormatVersion,
				Algorithm:      identity.AlgorithmEd25519SHA256,
				Sequence:       int64(position),
				Previous:       previous,
				PublicKey:      public,
				NextKeyDigests: []string{identity.KeyDigest(nextPublic)},
				Members:        members,
			}}
		}
		event, err = identity.Sign(event, private)
		require.NoError(t, err)
		events = append(events, event)
		public, private = nextPublic, next
	}
	hash, err := identity.Digest(events[0])
	require.NoError(t, err)

	resolve := func(count int) identity.Resolution {
		stored := export.DeepCopy()
		stored.Status.IdentityHash = hash
		stored.Status.Identity = &identityv1alpha1.HolderStatus{Log: identity.EventsToAPI(events[:count])}
		resolution := identity.ResolveHolders(hash, []identity.Holder{ForAPIExport(stored)}, identity.Platform{})
		require.NoError(t, resolution.Err)
		return resolution
	}
	pinAt := func(count int) *identityv1alpha1.Pin {
		pin := identity.PinToAPI(identity.PinOf(resolve(count).State))
		return &pin
	}

	cases := map[string]struct {
		pinned     *identityv1alpha1.Pin
		resolution identity.Resolution
		expected   *identityv1alpha1.Pin
	}{
		"a consumer without a pin gets none from a holder it does not accept": {
			resolution: resolve(3),
		},
		"the pin moves on with the log": {
			pinned:     pinAt(2),
			resolution: resolve(3),
			expected:   pinAt(3),
		},
		"an older copy of the log does not move it back": {
			pinned:     pinAt(3),
			resolution: resolve(2),
			expected:   pinAt(3),
		},
		"an identity without a log does not remove it": {
			pinned:     pinAt(3),
			resolution: identity.Resolution{Unlogged: true},
			expected:   pinAt(3),
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, cas.expected, FollowPin(cas.pinned, cas.resolution))
		})
	}
}
