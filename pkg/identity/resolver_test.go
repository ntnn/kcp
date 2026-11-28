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

package identity

import (
	"errors"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
)

// testHolder is a holder backed by an APIExport. group and resource
// are free so that one test can have holders of several kinds.
type testHolder struct {
	group    string
	resource string
	export   *apisv1alpha2.APIExport
}

var _ Holder = testHolder{}

// newTestHolder returns a holder named name in the cluster "cluster-<name>",
// the reference holderRef(name) stands for.
func newTestHolder(name string) testHolder {
	reference := holderRef(name)
	return testHolder{
		group:    reference.Group,
		resource: reference.Resource,
		export: &apisv1alpha2.APIExport{
			ObjectMeta: metav1.ObjectMeta{
				Name:            reference.Name,
				UID:             types.UID("uid-" + name),
				ResourceVersion: "1",
				Annotations:     map[string]string{logicalcluster.AnnotationKey: reference.Cluster},
			},
			Spec: apisv1alpha2.APIExportSpec{
				Identity: &apisv1alpha2.Identity{},
			},
		},
	}
}

// claiming sets the hash and the log in the status of the holder.
func (holder testHolder) claiming(hash string, log Log) testHolder {
	holder.export.Status.IdentityHash = hash
	holder.export.Status.Identity = &identityv1alpha1.HolderStatus{
		Log:  EventsToAPI(log.Events),
		Fork: EventsToAPI(log.Fork),
	}
	return holder
}

// proving sets the shared member proof in the status of the holder.
func (holder testHolder) proving(proof SharedMemberProof) testHolder {
	if holder.export.Status.Identity == nil {
		holder.export.Status.Identity = &identityv1alpha1.HolderStatus{}
	}
	holder.export.Status.Identity.SharedMemberProof = &identityv1alpha1.SharedMemberProof{Signature: proof.Signature}
	return holder
}

func (holder testHolder) Reference() HolderReference {
	return HolderReference{
		Group:    holder.group,
		Resource: holder.resource,
		Cluster:  logicalcluster.From(holder.export).String(),
		Name:     holder.export.Name,
	}
}

func (holder testHolder) Meta() metav1.Object {
	return holder.export
}

func (holder testHolder) SecretRef() *corev1.SecretReference {
	return holder.export.Spec.Identity.SecretRef
}

func (holder testHolder) Spec() identityv1alpha1.HolderSpec {
	return holder.export.Spec.Identity.HolderSpec
}

func (holder testHolder) IdentityHash() string {
	return holder.export.Status.IdentityHash
}

func (holder testHolder) SetIdentityHash(hash string) {
	holder.export.Status.IdentityHash = hash
}

func (holder testHolder) Status() *identityv1alpha1.HolderStatus {
	return holder.export.Status.Identity
}

func (holder testHolder) SetStatus(status *identityv1alpha1.HolderStatus) {
	holder.export.Status.Identity = status
}

func (holder testHolder) Conditions() conditions.Setter {
	return holder.export
}

func (holder testHolder) ValidCondition() conditionsv1alpha1.ConditionType {
	return apisv1alpha2.APIExportIdentityValid
}

// lookupOf returns a lookup over fixed holders.
func lookupOf(holders ...Holder) Lookup {
	return func(string) ([]Holder, error) {
		return holders, nil
	}
}

func TestResolver_Resolve(t *testing.T) {
	t.Parallel()

	// A native identity: a names itself and b.
	inception := newInception(t, 1, []byte{2}, func(body *Inception) {
		body.Members = []HolderReference{holderRef("a"), holderRef("b")}
	})
	hash := digestOf(t, inception)
	removed := newRotate(t, inception, 2, []byte{3}, func(body *Rotate) {
		body.Members = []HolderReference{holderRef("a")}
	})
	competing := newRotate(t, inception, 2, []byte{66}, func(body *Rotate) {
		body.Members = []HolderReference{holderRef("attacker")}
	})
	log := Log{Events: []Event{inception}}

	otherKind := newTestHolder("b")
	otherKind.group = "cache.kcp.io"
	otherKind.resource = "clustercachedresources"

	cases := map[string]struct {
		holders  []Holder
		valid    bool
		members  []HolderReference
		sequence int64
		err      error
	}{
		"a named holder is a member": {
			holders: []Holder{
				newTestHolder("a").claiming(hash, log),
				newTestHolder("b").claiming(hash, log),
			},
			valid:   true,
			members: []HolderReference{holderRef("a"), holderRef("b")},
		},
		"a named holder without a log of its own is a member": {
			holders: []Holder{
				newTestHolder("a").claiming(hash, log),
				newTestHolder("b").claiming(hash, Log{}),
			},
			valid:   true,
			members: []HolderReference{holderRef("a"), holderRef("b")},
		},
		// S1
		"a holder that claims the hash but is not named is no member": {
			holders: []Holder{
				newTestHolder("a").claiming(hash, log),
				newTestHolder("attacker").claiming(hash, Log{}),
			},
			valid:   true,
			members: []HolderReference{holderRef("a")},
		},
		// S2
		"a copy of the public log makes no member": {
			holders: []Holder{
				newTestHolder("a").claiming(hash, log),
				newTestHolder("attacker").claiming(hash, log),
			},
			valid:   true,
			members: []HolderReference{holderRef("a")},
		},
		"a holder of another kind with the name of a member is no member": {
			holders: []Holder{
				newTestHolder("a").claiming(hash, log),
				otherKind.claiming(hash, log),
			},
			valid:   true,
			members: []HolderReference{holderRef("a")},
		},
		"the longest log of all holders counts": {
			holders: []Holder{
				newTestHolder("a").claiming(hash, Log{Events: []Event{inception, removed}}),
				newTestHolder("b").claiming(hash, log),
			},
			valid:    true,
			members:  []HolderReference{holderRef("a")},
			sequence: 1,
		},
		"a fork invalidates the identity for every holder": {
			holders: []Holder{
				newTestHolder("a").claiming(hash, Log{Events: []Event{inception, removed}}),
				newTestHolder("b").claiming(hash, Log{Events: []Event{inception, competing}}),
				newTestHolder("attacker").claiming(hash, Log{Events: []Event{inception, competing}}),
			},
		},
		"no holder": {
			err: ErrEmptyLog,
		},
		"holders with events of which none verifies": {
			holders: []Holder{
				newTestHolder("a").claiming(hash, Log{Events: []Event{removed}}),
			},
			err: ErrEmptyLog,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			resolver := NewResolver(nil)
			resolver.Register(lookupOf(cas.holders...))

			resolution, err := resolver.Resolve(hash)
			require.NoError(t, err)
			if len(cas.holders) == 0 {
				// Without any holder nothing claims the identity: it is the unlogged case with no member.
				assert.Empty(t, resolution.Members())
				return
			}
			require.ErrorIs(t, resolution.Err, cas.err)
			assert.Equal(t, cas.valid, resolution.Valid())
			assert.Equal(t, cas.members, resolution.Members())
			for _, member := range cas.members {
				assert.True(t, resolution.IsMember(member))
			}
			assert.False(t, resolution.IsMember(holderRef("attacker")))
			if cas.valid {
				assert.Equal(t, cas.sequence, resolution.State.Sequence)
			}
		})
	}
}

// Two kinds of holder serve one identity.
func TestResolver_Resolve_kinds(t *testing.T) {
	t.Parallel()

	cached := HolderReference{
		Group:    "cache.kcp.io",
		Resource: "clustercachedresources",
		Cluster:  "cluster-a",
		Name:     "a",
	}
	inception := newInception(t, 1, []byte{2}, func(body *Inception) {
		body.Members = []HolderReference{holderRef("a"), cached}
	})
	hash := digestOf(t, inception)
	log := Log{Events: []Event{inception}}

	resource := newTestHolder("a")
	resource.group = cached.Group
	resource.resource = cached.Resource

	resolver := NewResolver(nil)
	resolver.Register(lookupOf(newTestHolder("a").claiming(hash, log)))
	resolver.Register(lookupOf(resource.claiming(hash, Log{})))

	resolution, err := resolver.Resolve(hash)
	require.NoError(t, err)
	assert.True(t, resolution.Valid())
	assert.ElementsMatch(t, []HolderReference{holderRef("a"), cached}, resolution.Members())
}

func TestResolver_Resolve_legacy(t *testing.T) {
	t.Parallel()

	key := []byte("legacy key")
	derived, err := DeriveLegacy(key)
	require.NoError(t, err)
	inception, err := LegacyInception(key)
	require.NoError(t, err)
	log := Log{Events: []Event{inception}}

	proofFor := func(name string) SharedMemberProof {
		proof, err := SignSharedMember(legacyHash, holderRef(name), derived.SharedMember)
		require.NoError(t, err)
		return proof
	}
	revoked := newRotate(t, inception, 0, []byte{3}, func(body *Rotate) {
		body.PublicKey = publicOf(derived.Next)
		body.Members = []HolderReference{holderRef("a")}
		body.SharedMemberKey = nil
	})
	revoked, err = Sign(revoked, derived.Next)
	require.NoError(t, err)

	otherInception := newInception(t, 60, []byte{61}, func(body *Inception) {
		body.Members = []HolderReference{holderRef("attacker")}
	})
	joiner := newTestHolder("attacker").claiming(legacyHash, Log{})
	joiner.export.Spec.Identity.Hash = legacyHash

	cases := map[string]struct {
		holders  []Holder
		seals    []Seal
		valid    bool
		unlogged bool
		kind     Kind
		members  []HolderReference
		err      error
	}{
		"two holders of one secret share one log and both serve": {
			holders: []Holder{
				newTestHolder("a").claiming(legacyHash, log).proving(proofFor("a")),
				newTestHolder("b").claiming(legacyHash, log).proving(proofFor("b")),
			},
			valid:   true,
			kind:    KindUnverified,
			members: []HolderReference{holderRef("a"), holderRef("b")},
		},
		// S5
		"a proof copied from another holder makes no member": {
			holders: []Holder{
				newTestHolder("a").claiming(legacyHash, log).proving(proofFor("a")),
				newTestHolder("attacker").claiming(legacyHash, log).proving(proofFor("a")),
			},
			valid:   true,
			kind:    KindUnverified,
			members: []HolderReference{holderRef("a")},
		},
		// S3
		"after the shared member key is revoked a proof makes no member": {
			holders: []Holder{
				newTestHolder("a").claiming(legacyHash, Log{Events: []Event{inception, revoked}}).proving(proofFor("a")),
				newTestHolder("b").claiming(legacyHash, log).proving(proofFor("b")),
			},
			valid:   true,
			kind:    KindUnverified,
			members: []HolderReference{holderRef("a")},
		},
		"a certified log": {
			holders: []Holder{
				newTestHolder("a").claiming(legacyHash, log).proving(proofFor("a")),
			},
			seals:   []Seal{certificationSeal(t, legacyHash, inception)},
			valid:   true,
			kind:    KindCertified,
			members: []HolderReference{holderRef("a")},
		},
		// A9
		"logs from different inception events invalidate an uncertified identity": {
			holders: []Holder{
				newTestHolder("a").claiming(legacyHash, log).proving(proofFor("a")),
				newTestHolder("attacker").claiming(legacyHash, Log{Events: []Event{otherInception}}),
			},
		},
		// S18
		"a certification keeps the log against another inception event": {
			holders: []Holder{
				newTestHolder("a").claiming(legacyHash, log).proving(proofFor("a")),
				newTestHolder("attacker").claiming(legacyHash, Log{Events: []Event{otherInception}}),
			},
			seals:   []Seal{certificationSeal(t, legacyHash, inception)},
			valid:   true,
			kind:    KindCertified,
			members: []HolderReference{holderRef("a")},
		},
		"a replaced log of a certified identity is refused": {
			holders: []Holder{
				newTestHolder("a").claiming(legacyHash, Log{Events: []Event{otherInception}}),
			},
			seals: []Seal{certificationSeal(t, legacyHash, inception)},
			err:   ErrEmptyLog,
		},
		"two certifications invalidate the identity": {
			holders: []Holder{
				newTestHolder("a").claiming(legacyHash, log).proving(proofFor("a")),
				newTestHolder("attacker").claiming(legacyHash, Log{Events: []Event{otherInception}}),
			},
			seals: []Seal{
				certificationSeal(t, legacyHash, inception),
				certificationSeal(t, legacyHash, otherInception),
			},
			err: ErrConflictingCertification,
		},
		"without a log on any holder the identity works as without logs": {
			holders: []Holder{
				newTestHolder("a").claiming(legacyHash, Log{}),
				newTestHolder("b").claiming(legacyHash, Log{}),
			},
			valid:    true,
			unlogged: true,
			members:  []HolderReference{holderRef("a"), holderRef("b")},
		},
		// S1
		"a holder that joined an unlogged identity by hash is no member": {
			holders: []Holder{
				newTestHolder("a").claiming(legacyHash, Log{}),
				joiner,
			},
			valid:    true,
			unlogged: true,
			members:  []HolderReference{holderRef("a")},
		},
		"a sealed identity is never unlogged": {
			holders: []Holder{
				newTestHolder("a").claiming(legacyHash, Log{}),
			},
			seals: []Seal{certificationSeal(t, legacyHash, inception)},
			err:   ErrEmptyLog,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			platform := newPlatform(t, cas.seals...)
			resolver := NewResolver(func() Platform { return platform })
			resolver.Register(lookupOf(cas.holders...))

			resolution, err := resolver.Resolve(legacyHash)
			require.NoError(t, err)
			require.ErrorIs(t, resolution.Err, cas.err)
			assert.Equal(t, cas.valid, resolution.Valid())
			assert.Equal(t, cas.unlogged, resolution.Unlogged)
			assert.Equal(t, cas.members, resolution.Members())
			assert.False(t, resolution.IsMember(holderRef("attacker")))
			if cas.valid && !cas.unlogged {
				assert.Equal(t, cas.kind, resolution.State.Kind)
			}
		})
	}
}

// S21: what a replicated object says of itself is no proof.
func TestResolver_Resolve_claims(t *testing.T) {
	t.Parallel()

	inception := newInception(t, 1, []byte{2}, nil)
	hash := digestOf(t, inception)
	log := Log{Events: []Event{inception}}

	attacker := newTestHolder("attacker").claiming(hash, log)
	conditions.MarkTrue(attacker.export, apisv1alpha2.APIExportIdentityValid)
	other := newTestHolder("other").claiming(legacyHash, log)

	resolver := NewResolver(nil)
	resolver.Register(lookupOf(newTestHolder("a").claiming(hash, log), attacker, other))

	resolution, err := resolver.Resolve(hash)
	require.NoError(t, err)
	assert.True(t, resolution.Valid())
	assert.Equal(t, []HolderReference{holderRef("a")}, resolution.Members(),
		"a hash in the status and a true IdentityValid condition make no member")
	assert.False(t, resolution.IsMember(holderRef("other")), "a holder that claims another hash is not looked at")
}

func TestResolver_Resolve_lookupError(t *testing.T) {
	t.Parallel()

	failure := errors.New("indexer failed")
	resolver := NewResolver(nil)
	resolver.Register(func(string) ([]Holder, error) {
		return nil, failure
	})

	_, err := resolver.Resolve(legacyHash)
	require.ErrorIs(t, err, failure)
}

// A resolution is reused until a holder or the platform log changes.
func TestResolver_Resolve_reuse(t *testing.T) {
	t.Parallel()

	inception := newInception(t, 1, []byte{2}, nil)
	hash := digestOf(t, inception)
	removed := newRotate(t, inception, 2, []byte{3}, func(body *Rotate) {
		body.Members = []HolderReference{holderRef("b")}
	})
	recovery := newRecovery(t, inception, []byte{9}, nil)

	holder := newTestHolder("a").claiming(hash, Log{Events: []Event{inception}})
	platform := Platform{}
	resolver := NewResolver(func() Platform { return platform })
	resolver.Register(lookupOf(holder))

	first, err := resolver.Resolve(hash)
	require.NoError(t, err)
	require.True(t, first.IsMember(holderRef("a")))

	// The status changes without a new resource version: the informer never does that,
	// the test does to see the stored resolution returned.
	holder.claiming(hash, Log{Events: []Event{inception, removed}})
	stale, err := resolver.Resolve(hash)
	require.NoError(t, err)
	assert.True(t, stale.IsMember(holderRef("a")), "an unchanged holder is not verified again")

	holder.export.ResourceVersion = strconv.Itoa(2)
	fresh, err := resolver.Resolve(hash)
	require.NoError(t, err)
	assert.False(t, fresh.IsMember(holderRef("a")), "a changed holder is verified again")

	holder.claiming(hash, Log{Events: []Event{inception, recovery}})
	holder.export.ResourceVersion = strconv.Itoa(3)
	unsealed, err := resolver.Resolve(hash)
	require.NoError(t, err)
	assert.Equal(t, int64(0), unsealed.State.Sequence, "an unsealed recovery is not applied")

	platform = newPlatform(t, recoverySeal(t, hash, recovery))
	sealed, err := resolver.Resolve(hash)
	require.NoError(t, err)
	assert.Equal(t, int64(1), sealed.State.Sequence, "a changed platform log is verified against")
}

func BenchmarkResolver_Resolve(b *testing.B) {
	t := &testing.T{}
	chain := newChain(t, 30)
	hash := digestOf(t, chain[0])
	holder := newTestHolder("a").claiming(hash, Log{Events: chain})
	resolver := NewResolver(nil)
	resolver.Register(lookupOf(holder))

	b.Run("changed holder, 31 events", func(b *testing.B) {
		for index := range b.N {
			holder.export.ResourceVersion = strconv.Itoa(index)
			if _, err := resolver.Resolve(hash); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("unchanged holder", func(b *testing.B) {
		for range b.N {
			if _, err := resolver.Resolve(hash); err != nil {
				b.Fatal(err)
			}
		}
	})
}
