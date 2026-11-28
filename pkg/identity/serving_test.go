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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
)

func TestServing_Check(t *testing.T) {
	t.Parallel()

	fix := newFixture(t)
	hash := fix.hash
	keys := fix.keys

	named := Record{
		Anchor:  fix.anchor(),
		Current: new(fix.statement(keys[0], hash, 1, fix.second)),
	}
	forked := Record{
		Anchor: fix.anchor(),
		Evidence: []SignedStatement{
			fix.transition(keys[0], keys[1], hash, 1, fix.owner),
			fix.transition(keys[0], keys[2], hash, 1, fix.owner),
		},
	}

	owner := fix.holder(fix.owner, hash, named, keys[0])
	member := fix.holder(fix.second, hash, named, nil)
	member.spec.Hash = hash
	intruder := fix.holder(fix.intruder, hash, named, nil)
	intruder.spec.Hash = hash
	legacy := fix.holder(fix.third, fix.legacyHash, Record{Anchor: fix.anchor()}, keys[0])

	resolver := NewResolver(nil)
	resolver.Register("fake", IndexedHolders(fakeIndexer(t, owner, member, intruder, legacy), nil, fakeHoldersByHash, adaptFakeHolder))

	forkedOwner := fix.holder(fix.owner, hash, forked, keys[0])
	forkedResolver := NewResolver(nil)
	forkedResolver.Register("fake", IndexedHolders(fakeIndexer(t, forkedOwner), nil, fakeHoldersByHash, adaptFakeHolder))

	failingResolver := NewResolver(nil)
	failingResolver.Register("fake", func(string) ([]Holder, error) {
		return nil, ErrNotSynced
	})

	on := func() bool { return true }
	off := func() bool { return false }

	cases := map[string]struct {
		serving *Serving
		holder  *fakeHolder
		wantErr error
	}{
		"gate on: holder with the master key":      {NewServing(resolver, on), owner, nil},
		"gate on: named holder":                    {NewServing(resolver, on), member, nil},
		"gate on, S1: holder that is not named":    {NewServing(resolver, on), intruder, ErrNotMember},
		"gate on: legacy holder with the key":      {NewServing(resolver, on), legacy, nil},
		"gate on: holder of a forked identity":     {NewServing(forkedResolver, on), forkedOwner, ErrNotMember},
		"gate on: holders cannot be listed":        {NewServing(failingResolver, on), owner, ErrNotSynced},
		"gate off: legacy holder":                  {NewServing(resolver, off), legacy, nil},
		"gate off, F16: holder of a native key":    {NewServing(resolver, off), owner, ErrNeedsStatements},
		"gate off, F16: holder joined by hash":     {NewServing(resolver, off), intruder, ErrNeedsStatements},
		"gate off: named holder joined by hash":    {NewServing(resolver, off), member, ErrNeedsStatements},
		"no serving at all: legacy holder":         {nil, legacy, nil},
		"no serving at all: holder joined by hash": {nil, intruder, ErrNeedsStatements},
		"zero serving: holder of a native key":     {&Serving{}, owner, ErrNeedsStatements},
		"no resolver: legacy holder":               {NewServing(nil, on), legacy, nil},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			err := cas.serving.Check(cas.holder)
			if cas.wantErr == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, cas.wantErr)
		})
	}
}

func TestServing_CheckBound(t *testing.T) {
	t.Parallel()

	fix := newFixture(t)
	owner := fix.holder(fix.owner, fix.hash, Record{Anchor: fix.anchor()}, fix.keys[0])
	intruder := fix.holder(fix.intruder, fix.hash, Record{Anchor: fix.anchor()}, nil)
	resolver := NewResolver(nil)
	resolver.Register("fake", IndexedHolders(fakeIndexer(t, owner, intruder), nil, fakeHoldersByHash, adaptFakeHolder))

	failing := NewResolver(nil)
	failing.Register("fake", func(string) ([]Holder, error) {
		return nil, ErrNotSynced
	})

	on := func() bool { return true }
	off := func() bool { return false }
	var none *Serving

	cases := map[string]struct {
		serving   *Serving
		hash      string
		reference HolderReference
		wantErr   error
	}{
		"holder that is a member":                   {NewServing(resolver, on), fix.hash, fix.owner, nil},
		"holder that exists and is no member":       {NewServing(resolver, on), fix.hash, fix.intruder, ErrNotMember},
		"holder that is gone keeps its consumers":   {NewServing(resolver, on), fix.hash, fix.third, nil},
		"holders cannot be listed":                  {NewServing(failing, on), fix.hash, fix.owner, ErrNotSynced},
		"gate off: the caller keeps its own checks": {NewServing(resolver, off), fix.hash, fix.intruder, nil},
		"no serving at all":                         {none, fix.hash, fix.intruder, nil},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			err := cas.serving.CheckBound(cas.hash, cas.reference)
			if cas.wantErr == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, cas.wantErr)
		})
	}

	assert.False(t, none.Enabled())
}

func TestCheckWithoutStatements(t *testing.T) {
	t.Parallel()

	fix := newFixture(t)

	// A holder whose status says nothing, as someone with write access to the cache server could make it,
	// looks like a holder of the old model. That is what a shard with the gate off trusts anyway.
	stripped := &fakeHolder{reference: fix.owner, hash: fix.hash}
	require.NoError(t, checkWithoutStatements(stripped))

	shortAnchor := &fakeHolder{
		reference: fix.owner,
		hash:      fix.hash,
		status:    &identityv1alpha1.HolderStatus{Anchor: []byte("short")},
	}
	require.NoError(t, checkWithoutStatements(shortAnchor))

	native := &fakeHolder{
		reference: fix.owner,
		hash:      fix.hash,
		status:    &identityv1alpha1.HolderStatus{Anchor: fix.anchor()},
	}
	require.ErrorIs(t, checkWithoutStatements(native), ErrNeedsStatements)
}
