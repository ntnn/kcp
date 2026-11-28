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

package apiidentity

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	adminv1alpha1 "github.com/kcp-dev/sdk/apis/admin/v1alpha1"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/identity/holder"
)

// logged is an identity with a key event log and the exports that claim it.
type logged struct {
	hash string
	// next signs the next rotate event.
	next   ed25519.PrivateKey
	events []identity.Event
}

// newLogged starts a log that names the members.
func newLogged(t *testing.T, members ...*apisv1alpha2.APIExport) *logged {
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
		Members:        references(members),
	}}, private)
	require.NoError(t, err)
	hash, err := identity.Digest(inception)
	require.NoError(t, err)
	return &logged{
		hash:   hash,
		next:   next,
		events: []identity.Event{inception},
	}
}

// rotation returns a rotate event that follows the log and names the members.
// It is not added to the log, so two calls give two competing events.
func (l *logged) rotation(t *testing.T, members ...*apisv1alpha2.APIExport) identity.Event {
	t.Helper()
	previous, err := identity.Digest(l.events[len(l.events)-1])
	require.NoError(t, err)
	public, _ := l.next.Public().(ed25519.PublicKey)
	following, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	event, err := identity.Sign(identity.Event{Rotate: &identity.Rotate{
		Version:        identity.FormatVersion,
		Algorithm:      identity.AlgorithmEd25519SHA256,
		Sequence:       int64(len(l.events)),
		Previous:       previous,
		PublicKey:      public,
		NextKeyDigests: []string{identity.KeyDigest(following)},
		Members:        references(members),
	}}, l.next)
	require.NoError(t, err)
	return event
}

// store writes the hash and the events into the status of the export.
func (l *logged) store(export *apisv1alpha2.APIExport, events ...identity.Event) *apisv1alpha2.APIExport {
	export.Status.IdentityHash = l.hash
	export.Status.Identity = &identityv1alpha1.HolderStatus{Log: identity.EventsToAPI(events)}
	return export
}

func references(exports []*apisv1alpha2.APIExport) []identity.HolderReference {
	refs := make([]identity.HolderReference, 0, len(exports))
	for _, export := range exports {
		refs = append(refs, holder.ForAPIExport(export).Reference())
	}
	return refs
}

func TestProject_keyEventIdentities(t *testing.T) {
	t.Parallel()

	platform := &identity.Platform{}

	t.Run("the owner is the member the last event names first, not the oldest export", func(t *testing.T) {
		t.Parallel()
		oldest := export("ws-a", "wildwest", "", 1)
		authority := export("ws-b", "wildwest", "", 5)
		log := newLogged(t, authority, oldest)
		log.store(oldest, log.events...)
		log.store(authority, log.events...)

		entry := Project(log.hash, []*apisv1alpha2.APIExport{oldest, authority}, IsCoreExport, platform)
		assert.Equal(t, ref("ws-b", "wildwest"), entry.Status.Owner)
		require.Len(t, entry.Status.Holders, 1)
		assert.Equal(t, ref("ws-a", "wildwest"), entry.Status.Holders[0].ExportReference)
		assert.True(t, conditions.IsTrue(entry, adminv1alpha1.APIIdentityValid))
		assert.Equal(t, identityv1alpha1.LogStatusNative, entry.Status.LogStatus)
		assert.Equal(t, adminv1alpha1.Labels(ref("ws-b", "wildwest"), false), entry.Labels)
	})

	// S1, S21
	t.Run("an export that claims the hash without being a member is no holder", func(t *testing.T) {
		t.Parallel()
		owner := export("ws-b", "wildwest", "", 5)
		attacker := export("ws-a", "wildwest", "", 1)
		log := newLogged(t, owner)
		log.store(owner, log.events...)
		log.store(attacker, log.events...)
		conditions.MarkTrue(attacker, apisv1alpha2.APIExportIdentityValid)

		entry := Project(log.hash, []*apisv1alpha2.APIExport{attacker, owner}, IsCoreExport, platform)
		assert.Equal(t, ref("ws-b", "wildwest"), entry.Status.Owner, "the older export of the attacker does not own the identity")
		assert.Empty(t, entry.Status.Holders)
		assert.Nil(t, conditions.Get(entry, adminv1alpha1.APIIdentityShared))
	})

	// F11
	t.Run("a forked identity has an entry that says it is not valid, and no holder", func(t *testing.T) {
		t.Parallel()
		first := export("ws-a", "wildwest", "", 1)
		second := export("ws-b", "wildwest", "", 5)
		log := newLogged(t, first, second)
		log.store(first, append(log.events, log.rotation(t, first))...)
		log.store(second, append(log.events, log.rotation(t, second))...)

		entry := Project(log.hash, []*apisv1alpha2.APIExport{first, second}, IsCoreExport, platform)
		require.NotNil(t, entry)
		valid := conditions.Get(entry, adminv1alpha1.APIIdentityValid)
		require.NotNil(t, valid)
		assert.Equal(t, identityv1alpha1.ForkedReason, valid.Reason)
		assert.Empty(t, entry.Status.Holders, "nobody serves a forked identity")
		assert.Equal(t, ref("ws-a", "wildwest"), entry.Status.Owner)
	})

	t.Run("a log that does not verify is reported", func(t *testing.T) {
		t.Parallel()
		forged := export("ws-a", "wildwest", "", 1)
		log := newLogged(t, forged)
		log.store(forged, log.rotation(t, forged))

		entry := Project(log.hash, []*apisv1alpha2.APIExport{forged}, IsCoreExport, platform)
		valid := conditions.Get(entry, adminv1alpha1.APIIdentityValid)
		require.NotNil(t, valid)
		assert.Equal(t, identityv1alpha1.LogInvalidReason, valid.Reason)
		assert.Empty(t, entry.Status.LogStatus)
	})

	t.Run("an identity without a log is projected as without the gate", func(t *testing.T) {
		t.Parallel()
		exports := []*apisv1alpha2.APIExport{
			export("ws-b", "wildwest", hashA, 5),
			export("ws-a", "wildwest", hashA, 1),
		}
		assert.Equal(t, Project(hashA, exports, IsCoreExport, nil), Project(hashA, exports, IsCoreExport, platform))
	})
}

// The projector follows the log: a rotation that moves the authority moves the owner.
func TestProjector_keyEventIdentities(t *testing.T) {
	t.Parallel()

	first := export("ws-a", "wildwest", "", 1)
	second := export("ws-b", "wildwest", "", 5)
	log := newLogged(t, first, second)

	p := NewProjector(IsCoreExport, func() identity.Platform { return identity.Platform{} })
	p.OnAdd(log.store(first.DeepCopy(), log.events...), false)
	p.OnAdd(log.store(second.DeepCopy(), log.events...), false)

	entry, found := p.Get(log.hash)
	require.True(t, found)
	assert.Equal(t, ref("ws-a", "wildwest"), entry.Status.Owner)

	moved := append(log.events, log.rotation(t, second, first))
	p.OnUpdate(log.store(second.DeepCopy(), log.events...), log.store(second.DeepCopy(), moved...))

	entry, found = p.Get(log.hash)
	require.True(t, found)
	assert.Equal(t, ref("ws-b", "wildwest"), entry.Status.Owner, "the owner follows the first member of the last event")
	require.Len(t, entry.Status.Holders, 1)
	assert.Equal(t, ref("ws-a", "wildwest"), entry.Status.Holders[0].ExportReference)
}
