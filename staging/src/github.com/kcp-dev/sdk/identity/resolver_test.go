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
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/cache"

	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
)

const fakeHoldersByHash = "byHash"

// holder returns a fake holder at the reference that publishes the record and, with a key, a possession proof.
func (fix fixture) holder(reference HolderReference, hash string, record Record, proofKey ed25519.PrivateKey) *fakeHolder {
	fix.t.Helper()

	status := &identityv1alpha1.HolderStatus{}
	StoreRecord(status, record)
	if proofKey != nil {
		proof, err := SignPossession(proofKey, hash, reference)
		require.NoError(fix.t, err)
		status.PossessionProof = new(PossessionProofToAPI(proof))
	}

	holder := &fakeHolder{
		reference: reference,
		hash:      hash,
		status:    status,
	}
	holder.Name = reference.Name
	holder.UID = types.UID(reference.Cluster + "/" + reference.Name)
	holder.ResourceVersion = "1"
	return holder
}

func fakeIndexer(t testing.TB, holders ...*fakeHolder) cache.Indexer {
	t.Helper()

	indexer := cache.NewIndexer(
		func(obj any) (string, error) {
			holder, ok := obj.(*fakeHolder)
			if !ok {
				return "", fmt.Errorf("obj %T is not a fake holder", obj)
			}
			reference := holder.reference
			return reference.Group + "/" + reference.Resource + "/" + reference.Cluster + "/" + reference.Name, nil
		},
		cache.Indexers{
			fakeHoldersByHash: func(obj any) ([]string, error) {
				holder, ok := obj.(*fakeHolder)
				if !ok {
					return nil, fmt.Errorf("obj %T is not a fake holder", obj)
				}
				return []string{holder.hash}, nil
			},
		},
	)
	for _, holder := range holders {
		require.NoError(t, indexer.Add(holder))
	}
	return indexer
}

func adaptFakeHolder(obj any) (Holder, error) {
	holder, ok := obj.(*fakeHolder)
	if !ok {
		return nil, fmt.Errorf("obj %T is not a fake holder", obj)
	}
	return holder, nil
}

func TestResolver_Resolve(t *testing.T) {
	t.Parallel()

	fix := newFixture(t)
	hash := fix.hash
	legacy := fix.legacyHash
	keys := fix.keys

	cachedResource := fix.second
	cachedResource.Group = "cache.kcp.io"
	cachedResource.Resource = "clustercachedresources"

	plain := Record{Anchor: fix.anchor()}
	named := Record{
		Anchor:  fix.anchor(),
		Current: new(fix.statement(keys[0], hash, 1, fix.second, cachedResource)),
	}
	moved := Record{
		Anchor: fix.anchor(),
		Chain:  []SignedStatement{fix.transition(keys[0], keys[1], hash, 1, fix.second)},
	}
	legacyPlain := Record{Anchor: fix.anchor()}
	certified := Record{
		Anchor:        fix.anchor(),
		Certification: fix.certification(fix.platform, legacy, fix.anchor()),
	}

	type membership map[HolderReference]bool

	cases := map[string]struct {
		hash    string
		local   []*fakeHolder
		global  []*fakeHolder
		extra   []Record
		invalid InvalidReason
		status  AnchorStatus
		members membership
	}{
		"two kinds on one identity": {
			hash:  hash,
			local: []*fakeHolder{fix.holder(fix.owner, hash, named, keys[0])},
			global: []*fakeHolder{
				fix.holder(cachedResource, hash, named, nil),
			},
			status:  AnchorNative,
			members: membership{fix.owner: true, cachedResource: true},
		},
		"key holder with and without a possession proof": {
			hash: hash,
			local: []*fakeHolder{
				fix.holder(fix.owner, hash, plain, keys[0]),
				fix.holder(fix.third, hash, plain, nil),
			},
			status:  AnchorNative,
			members: membership{fix.owner: true, fix.third: false},
		},
		"named holder on another shard": {
			hash:    hash,
			local:   []*fakeHolder{fix.holder(fix.owner, hash, named, keys[0])},
			global:  []*fakeHolder{fix.holder(fix.second, hash, Record{}, nil)},
			status:  AnchorNative,
			members: membership{fix.owner: true, fix.second: true},
		},
		"holder with the old key after a transition": {
			hash: hash,
			local: []*fakeHolder{
				fix.holder(fix.owner, hash, moved, keys[0]),
				fix.holder(fix.third, hash, moved, keys[1]),
			},
			global:  []*fakeHolder{fix.holder(fix.second, hash, plain, nil)},
			status:  AnchorNative,
			members: membership{fix.owner: false, fix.third: true, fix.second: true},
		},
		"legacy identity without a certification is served by its key holders": {
			hash: legacy,
			local: []*fakeHolder{
				fix.holder(fix.owner, legacy, legacyPlain, keys[0]),
			},
			global: []*fakeHolder{
				fix.holder(fix.second, legacy, legacyPlain, keys[0]),
				fix.holder(fix.third, legacy, legacyPlain, nil),
			},
			status:  AnchorUnverified,
			members: membership{fix.owner: true, fix.second: true, fix.third: false},
		},
		"legacy identity with a certification on one holder": {
			hash:    legacy,
			local:   []*fakeHolder{fix.holder(fix.owner, legacy, legacyPlain, keys[0])},
			global:  []*fakeHolder{fix.holder(fix.second, legacy, certified, keys[0])},
			status:  AnchorCertified,
			members: membership{fix.owner: true, fix.second: true},
		},
		"R8: legacy identity whose holders publish different anchors": {
			hash:  legacy,
			local: []*fakeHolder{fix.holder(fix.owner, legacy, legacyPlain, keys[0])},
			global: []*fakeHolder{
				fix.holder(fix.intruder, legacy, Record{Anchor: PublicKey(fix.attacker)}, fix.attacker),
			},
			invalid: ReasonAnchorConflict,
			members: membership{fix.owner: false, fix.intruder: false},
		},
		"S15: replaced anchor on a replicated holder of a certified legacy identity": {
			hash:  legacy,
			local: []*fakeHolder{fix.holder(fix.owner, legacy, certified, keys[0])},
			global: []*fakeHolder{
				fix.holder(fix.intruder, legacy, Record{Anchor: PublicKey(fix.attacker)}, fix.attacker),
			},
			status:  AnchorCertified,
			members: membership{fix.owner: true, fix.intruder: false},
		},
		"legacy identity with two certifications": {
			hash:  legacy,
			local: []*fakeHolder{fix.holder(fix.owner, legacy, certified, keys[0])},
			global: []*fakeHolder{
				fix.holder(fix.second, legacy, Record{
					Anchor:        PublicKey(keys[1]),
					Certification: fix.certification(fix.platform, legacy, PublicKey(keys[1])),
				}, keys[1]),
			},
			invalid: ReasonCertificationConflict,
			members: membership{fix.owner: false, fix.second: false},
		},
		"S1: holder that joined by hash and is not named": {
			hash:    hash,
			local:   []*fakeHolder{fix.holder(fix.owner, hash, named, keys[0])},
			global:  []*fakeHolder{fix.holder(fix.intruder, hash, named, nil)},
			status:  AnchorNative,
			members: membership{fix.owner: true, fix.intruder: false},
		},
		"S1: holder that joined by hash with a proof of its own key": {
			hash:    hash,
			local:   []*fakeHolder{fix.holder(fix.owner, hash, named, keys[0])},
			global:  []*fakeHolder{fix.holder(fix.intruder, hash, named, fix.attacker)},
			status:  AnchorNative,
			members: membership{fix.owner: true, fix.intruder: false},
		},
		"S2: public state of the owner copied into the status of another holder": {
			hash:  hash,
			local: []*fakeHolder{fix.holder(fix.owner, hash, named, keys[0])},
			global: []*fakeHolder{
				func() *fakeHolder {
					copied := fix.holder(fix.owner, hash, named, keys[0])
					copied.reference = fix.intruder
					return copied
				}(),
			},
			status:  AnchorNative,
			members: membership{fix.owner: true, fix.intruder: false},
		},
		"S16: replicated object with the identity hash and nothing else": {
			hash:    hash,
			local:   []*fakeHolder{fix.holder(fix.owner, hash, plain, keys[0])},
			global:  []*fakeHolder{fix.holder(fix.intruder, hash, Record{}, nil)},
			status:  AnchorNative,
			members: membership{fix.owner: true, fix.intruder: false},
		},
		"the copy on this shard wins over a replaced replicated copy": {
			hash:  hash,
			local: []*fakeHolder{fix.holder(fix.owner, hash, plain, nil)},
			global: []*fakeHolder{
				fix.holder(fix.owner, hash, plain, keys[0]),
			},
			status:  AnchorNative,
			members: membership{fix.owner: false},
		},
		"extra record names a holder": {
			hash:    hash,
			local:   []*fakeHolder{fix.holder(fix.owner, hash, plain, keys[0])},
			global:  []*fakeHolder{fix.holder(fix.second, hash, Record{}, nil)},
			extra:   []Record{named},
			status:  AnchorNative,
			members: membership{fix.owner: true, fix.second: true},
		},
		"named holder without an object": {
			hash:    hash,
			local:   []*fakeHolder{fix.holder(fix.owner, hash, named, keys[0])},
			status:  AnchorNative,
			members: membership{fix.owner: true, fix.second: true},
		},
		"identity nobody holds": {
			hash:    hash,
			members: membership{fix.owner: false},
		},
		"empty identity hash matches no holder": {
			hash:    "",
			local:   []*fakeHolder{fix.holder(fix.owner, "", plain, keys[0])},
			members: membership{fix.owner: false},
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			resolver := NewResolver(fix.platformKeys())
			resolver.Register("fake", IndexedHolders(fakeIndexer(t, cas.local...), fakeIndexer(t, cas.global...), fakeHoldersByHash, adaptFakeHolder))

			resolution, err := resolver.Resolve(cas.hash, cas.extra...)
			require.NoError(t, err)

			assert.Equal(t, cas.invalid, resolution.State.Invalid)
			assert.Equal(t, cas.status, resolution.State.AnchorStatus)
			for reference, expected := range cas.members {
				assert.Equal(t, expected, resolution.IsMember(reference), "membership of %s/%s", reference.Cluster, reference.Name)
			}

			members := resolution.Members()
			listed := make([]HolderReference, 0, len(members))
			for _, member := range members {
				listed = append(listed, member.Reference)
				assert.True(t, cas.members[member.Reference], "Members lists %s/%s", member.Reference.Cluster, member.Reference.Name)
			}
			assert.True(t, slices.IsSortedFunc(listed, compareReferences), "Members are ordered by logical cluster and name")
		})
	}
}

func TestResolver_Resolve_kinds(t *testing.T) {
	t.Parallel()

	fix := newFixture(t)
	cachedResource := fix.second
	cachedResource.Resource = "clustercachedresources"
	record := Record{
		Anchor:  fix.anchor(),
		Current: new(fix.statement(fix.keys[0], fix.hash, 1, cachedResource)),
	}

	resolver := NewResolver(nil)
	resolver.Register("exports", IndexedHolders(
		fakeIndexer(t, fix.holder(fix.owner, fix.hash, record, fix.keys[0])), nil, fakeHoldersByHash, adaptFakeHolder,
	))

	t.Run("a statement published by one kind names a holder of another kind", func(t *testing.T) {
		t.Parallel()

		other := NewResolver(nil)
		other.Register("exports", IndexedHolders(
			fakeIndexer(t, fix.holder(fix.owner, fix.hash, record, fix.keys[0])), nil, fakeHoldersByHash, adaptFakeHolder,
		))
		other.Register("resources", IndexedHolders(
			fakeIndexer(t, fix.holder(cachedResource, fix.hash, Record{}, nil)), nil, fakeHoldersByHash, adaptFakeHolder,
		))

		resolution, err := other.Resolve(fix.hash)
		require.NoError(t, err)
		assert.Len(t, resolution.Holders, 2)
		assert.True(t, resolution.IsMember(fix.owner))
		assert.True(t, resolution.IsMember(cachedResource))
		assert.False(t, resolution.IsMember(fix.second), "the same cluster and name of another kind is another holder")
	})

	t.Run("an error of one kind fails the resolution", func(t *testing.T) {
		t.Parallel()

		failing := NewResolver(nil)
		failing.Register("exports", IndexedHolders(
			fakeIndexer(t, fix.holder(fix.owner, fix.hash, record, fix.keys[0])), nil, fakeHoldersByHash, adaptFakeHolder,
		))
		failing.Register("resources", func(string) ([]Holder, error) {
			return nil, errors.New("informer is not ready")
		})

		resolution, err := failing.Resolve(fix.hash)
		require.ErrorContains(t, err, "informer is not ready")
		assert.False(t, resolution.IsMember(fix.owner), "nobody is a member of a resolution that failed")
	})

	t.Run("an object of another type in the index fails the resolution", func(t *testing.T) {
		t.Parallel()

		indexer := cache.NewIndexer(
			func(any) (string, error) { return "key", nil },
			cache.Indexers{fakeHoldersByHash: func(any) ([]string, error) { return []string{fix.hash}, nil }},
		)
		require.NoError(t, indexer.Add("not a holder"))

		broken := NewResolver(nil)
		broken.Register("exports", IndexedHolders(indexer, nil, fakeHoldersByHash, adaptFakeHolder))

		_, err := broken.Resolve(fix.hash)
		require.Error(t, err)
	})

	t.Run("registering a kind again replaces it", func(t *testing.T) {
		t.Parallel()

		replaced := NewResolver(nil)
		replaced.Register("exports", IndexedHolders(
			fakeIndexer(t, fix.holder(fix.owner, fix.hash, record, fix.keys[0])), nil, fakeHoldersByHash, adaptFakeHolder,
		))
		before, err := replaced.Resolve(fix.hash)
		require.NoError(t, err)
		require.True(t, before.IsMember(fix.owner))

		replaced.Register("exports", IndexedHolders(fakeIndexer(t), nil, fakeHoldersByHash, adaptFakeHolder))
		after, err := replaced.Resolve(fix.hash)
		require.NoError(t, err)
		assert.Empty(t, after.Holders)
		assert.False(t, after.IsMember(fix.owner))
	})

	t.Run("the resolver from the parent still answers", func(t *testing.T) {
		t.Parallel()

		resolution, err := resolver.Resolve(fix.hash)
		require.NoError(t, err)
		assert.True(t, resolution.IsMember(fix.owner))
	})
}

func TestResolver_Resolve_cache(t *testing.T) {
	t.Parallel()

	fix := newFixture(t)
	holder := fix.holder(fix.owner, fix.hash, Record{Anchor: fix.anchor()}, fix.keys[0])
	indexer := fakeIndexer(t, holder)

	resolver := NewResolver(nil)
	resolver.Register("fake", IndexedHolders(indexer, nil, fakeHoldersByHash, adaptFakeHolder))

	first, err := resolver.Resolve(fix.hash)
	require.NoError(t, err)
	second, err := resolver.Resolve(fix.hash)
	require.NoError(t, err)
	require.True(t, first.IsMember(fix.owner))
	assert.Same(t, &first.Holders[0], &second.Holders[0], "an unchanged holder is not verified again")

	// The holder loses its proof: a new resource version must lead to a new verification.
	changed := fix.holder(fix.owner, fix.hash, Record{Anchor: fix.anchor()}, nil)
	changed.ResourceVersion = "2"
	require.NoError(t, indexer.Update(changed))

	third, err := resolver.Resolve(fix.hash)
	require.NoError(t, err)
	assert.False(t, third.IsMember(fix.owner), "a changed holder must not be answered from the cache")

	withExtra, err := resolver.Resolve(fix.hash, Record{
		Anchor:  fix.anchor(),
		Current: new(fix.statement(fix.keys[0], fix.hash, 1, fix.owner)),
	})
	require.NoError(t, err)
	assert.True(t, withExtra.IsMember(fix.owner))

	fourth, err := resolver.Resolve(fix.hash)
	require.NoError(t, err)
	assert.False(t, fourth.IsMember(fix.owner), "a resolution with extra records must not be cached")
}

func TestResolver_Resolve_withoutVersion(t *testing.T) {
	t.Parallel()

	fix := newFixture(t)
	holder := fix.holder(fix.owner, fix.hash, Record{Anchor: fix.anchor()}, fix.keys[0])
	holder.ResourceVersion = ""
	indexer := fakeIndexer(t, holder)

	resolver := NewResolver(nil)
	resolver.Register("fake", IndexedHolders(indexer, nil, fakeHoldersByHash, adaptFakeHolder))

	first, err := resolver.Resolve(fix.hash)
	require.NoError(t, err)
	require.True(t, first.IsMember(fix.owner))

	changed := fix.holder(fix.owner, fix.hash, Record{Anchor: fix.anchor()}, nil)
	changed.ResourceVersion = ""
	require.NoError(t, indexer.Update(changed))

	second, err := resolver.Resolve(fix.hash)
	require.NoError(t, err)
	assert.False(t, second.IsMember(fix.owner), "holders without a version are verified on every call")
}

func BenchmarkResolver_Resolve(b *testing.B) {
	fix := newFixture(b)
	members := manyHolders(MaxMembers)

	chain, keys := fix.chain(10, members...)
	record := Record{
		Anchor:  fix.anchor(),
		Chain:   chain,
		Current: new(fix.statement(keys[10], fix.hash, 11, members...)),
	}

	for _, cached := range []bool{true, false} {
		holders := make([]*fakeHolder, 0, len(members))
		for _, member := range members {
			holder := fix.holder(member, fix.hash, record, nil)
			if !cached {
				holder.ResourceVersion = ""
			}
			holders = append(holders, holder)
		}
		indexer := cache.NewIndexer(
			func(obj any) (string, error) {
				holder, err := adaptFakeHolder(obj)
				if err != nil {
					return "", err
				}
				return holder.Reference().Cluster, nil
			},
			cache.Indexers{
				fakeHoldersByHash: func(obj any) ([]string, error) {
					holder, err := adaptFakeHolder(obj)
					if err != nil {
						return nil, err
					}
					return []string{holder.IdentityHash()}, nil
				},
			},
		)
		for _, holder := range holders {
			require.NoError(b, indexer.Add(holder))
		}
		resolver := NewResolver(nil)
		resolver.Register("fake", IndexedHolders(indexer, nil, fakeHoldersByHash, adaptFakeHolder))

		b.Run(fmt.Sprintf("cached=%t", cached), func(b *testing.B) {
			for b.Loop() {
				resolution, err := resolver.Resolve(fix.hash)
				if err != nil || !resolution.IsMember(members[0]) {
					b.Fatal("resolution failed")
				}
			}
		})
	}
}

func TestWhenSynced(t *testing.T) {
	t.Parallel()

	fix := newFixture(t)
	holder := fix.holder(fix.owner, fix.hash, Record{Anchor: fix.anchor()}, fix.keys[0])
	synced := false

	resolver := NewResolver(nil)
	resolver.Register("fake", WhenSynced(
		IndexedHolders(fakeIndexer(t, holder), nil, fakeHoldersByHash, adaptFakeHolder),
		func() bool { return true },
		func() bool { return synced },
	))

	resolution, err := resolver.Resolve(fix.hash)
	require.ErrorIs(t, err, ErrNotSynced)
	assert.False(t, resolution.IsMember(fix.owner), "nobody is a member while a part of the holders is unknown")
	_, err = resolver.Holders(fix.hash)
	require.ErrorIs(t, err, ErrNotSynced)

	synced = true
	resolution, err = resolver.Resolve(fix.hash)
	require.NoError(t, err)
	assert.True(t, resolution.IsMember(fix.owner))
}

func TestResolver_Changed(t *testing.T) {
	t.Parallel()

	resolver := NewResolver(nil)
	var first, second []string
	resolver.Subscribe(func(identityHash string) { first = append(first, identityHash) })
	resolver.Subscribe(func(identityHash string) { second = append(second, identityHash) })

	resolver.Changed("abc")
	resolver.Changed("")
	resolver.Changed("def")

	assert.Equal(t, []string{"abc", "def"}, first)
	assert.Equal(t, []string{"abc", "def"}, second, "every subscriber hears of every change, an empty hash is no identity")
}
