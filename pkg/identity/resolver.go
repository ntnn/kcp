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
	"cmp"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"k8s.io/client-go/tools/cache"
)

// maxCachedResolutions bounds the resolutions kept between calls.
// All of them are dropped when the bound is reached.
const maxCachedResolutions = 4096

// ListFunc returns the holders of one kind with an identity hash,
// those on this shard and those on the others.
type ListFunc func(identityHash string) ([]Holder, error)

// Resolver answers who may serve an identity.
// It verifies everything the holders publish and trusts none of their conditions.
type Resolver struct {
	platformKeys []ed25519.PublicKey

	// mu protects kinds, resolutions and subscribers.
	mu          sync.RWMutex
	kinds       map[string]ListFunc
	resolutions map[string]cachedResolution
	subscribers []func(identityHash string)
}

type cachedResolution struct {
	fingerprint string
	resolution  Resolution
}

// NewResolver returns a resolver that accepts certifications and recoveries
// signed by one of the platform keys.
func NewResolver(platformKeys []ed25519.PublicKey) *Resolver {
	return &Resolver{
		platformKeys: slices.Clone(platformKeys),
		kinds:        map[string]ListFunc{},
		resolutions:  map[string]cachedResolution{},
	}
}

// PlatformKeys returns the platform keys of the resolver.
func (resolver *Resolver) PlatformKeys() []ed25519.PublicKey {
	return slices.Clone(resolver.platformKeys)
}

// Register adds a kind of holder. Registering a kind again replaces its list function.
func (resolver *Resolver) Register(kind string, list ListFunc) {
	resolver.mu.Lock()
	defer resolver.mu.Unlock()

	resolver.kinds[kind] = list
	clear(resolver.resolutions)
}

// Subscribe adds a function that is called with the hash of an identity one of whose holders changed.
// A controller subscribes to reconcile its holders of that identity.
func (resolver *Resolver) Subscribe(changed func(identityHash string)) {
	resolver.mu.Lock()
	defer resolver.mu.Unlock()

	resolver.subscribers = append(resolver.subscribers, changed)
}

// Changed tells every subscriber that a holder of the identity changed.
func (resolver *Resolver) Changed(identityHash string) {
	if identityHash == "" {
		return
	}

	resolver.mu.RLock()
	subscribers := slices.Clone(resolver.subscribers)
	resolver.mu.RUnlock()

	for _, changed := range subscribers {
		changed(identityHash)
	}
}

// Resolve returns the verified state of the identity and its holders.
// The extra records are merged with what the holders publish.
// The result is shared between callers and must not be changed.
func (resolver *Resolver) Resolve(identityHash string, extra ...Record) (Resolution, error) {
	if identityHash == "" {
		return Resolution{}, nil
	}

	holders, err := resolver.holders(identityHash)
	if err != nil {
		return Resolution{}, err
	}

	fingerprint, cacheable := fingerprintOf(holders)
	cacheable = cacheable && len(extra) == 0
	if cacheable {
		resolver.mu.RLock()
		kept, found := resolver.resolutions[identityHash]
		resolver.mu.RUnlock()
		if found && kept.fingerprint == fingerprint {
			return kept.resolution, nil
		}
	}

	resolution := Resolution{Holders: make([]Published, 0, len(holders))}
	records := make([]Record, 0, len(holders)+len(extra))
	for _, holder := range holders {
		published := Publish(holder)
		resolution.Holders = append(resolution.Holders, published)
		records = append(records, published.Record)
	}
	records = append(records, extra...)
	resolution.State = Merge(identityHash, records, resolver.platformKeys)
	if resolution.State.Valid() {
		head, err := HeadOf(resolution.State)
		if err != nil {
			return Resolution{}, err
		}
		resolution.Head = &head
	}

	if cacheable {
		resolver.mu.Lock()
		if len(resolver.resolutions) >= maxCachedResolutions {
			clear(resolver.resolutions)
		}
		resolver.resolutions[identityHash] = cachedResolution{
			fingerprint: fingerprint,
			resolution:  resolution,
		}
		resolver.mu.Unlock()
	}
	return resolution, nil
}

// Holders returns what every holder of the identity publishes, unverified,
// ordered by logical cluster and name.
func (resolver *Resolver) Holders(identityHash string) ([]Published, error) {
	if identityHash == "" {
		return nil, nil
	}
	holders, err := resolver.holders(identityHash)
	if err != nil {
		return nil, err
	}
	published := make([]Published, 0, len(holders))
	for _, holder := range holders {
		published = append(published, Publish(holder))
	}
	return published, nil
}

// holders returns the holders of every registered kind, ordered by logical cluster and name.
func (resolver *Resolver) holders(identityHash string) ([]Holder, error) {
	resolver.mu.RLock()
	kinds := make([]string, 0, len(resolver.kinds))
	for kind := range resolver.kinds {
		kinds = append(kinds, kind)
	}
	slices.Sort(kinds)
	lists := make([]ListFunc, 0, len(kinds))
	for _, kind := range kinds {
		lists = append(lists, resolver.kinds[kind])
	}
	resolver.mu.RUnlock()

	var holders []Holder
	for i, list := range lists {
		listed, err := list(identityHash)
		if err != nil {
			return nil, fmt.Errorf("listing %s of identity %q: %w", kinds[i], identityHash, err)
		}
		holders = append(holders, listed...)
	}
	slices.SortFunc(holders, func(a, b Holder) int {
		return compareReferences(a.Reference(), b.Reference())
	})
	return holders, nil
}

// fingerprintOf returns a value that changes when a holder changes.
// It reports false when a holder has no version, so nothing can be said.
func fingerprintOf(holders []Holder) (string, bool) {
	var fingerprint strings.Builder
	for _, holder := range holders {
		version := versionOf(holder)
		if version == "" {
			return "", false
		}
		reference := holder.Reference()
		fmt.Fprintf(&fingerprint, "%q %q %q %q %q\n", reference.Group, reference.Resource, reference.Cluster, reference.Name, version)
	}
	return fingerprint.String(), true
}

// versionOf returns a value that changes whenever the holder changes, empty when that is not known.
func versionOf(holder Holder) string {
	if holder.GetUID() == "" || holder.GetResourceVersion() == "" {
		return ""
	}
	return string(holder.GetUID()) + "/" + holder.GetResourceVersion()
}

// compareReferences orders holders by logical cluster, then name, then kind.
func compareReferences(a, b HolderReference) int {
	return cmp.Or(
		cmp.Compare(a.Cluster, b.Cluster),
		cmp.Compare(a.Name, b.Name),
		cmp.Compare(a.Group, b.Group),
		cmp.Compare(a.Resource, b.Resource),
	)
}

// Resolution is the verified state of an identity together with its holders.
type Resolution struct {
	State State
	// Head is the head of a valid state, nil when the state is not valid.
	Head *Head
	// Holders are the objects that claim the identity, ordered by logical cluster and name.
	// Being listed here says nothing about being a member.
	Holders []Published
}

// IsMember reports whether the holder at the reference may serve the identity.
func (resolution Resolution) IsMember(reference HolderReference) bool {
	for _, holder := range resolution.Holders {
		if holder.Reference == reference {
			return resolution.State.IsMember(reference, holder.Proof)
		}
	}
	return resolution.State.Names(reference)
}

// Holds reports whether an object at the reference claims the identity.
func (resolution Resolution) Holds(reference HolderReference) bool {
	return slices.ContainsFunc(resolution.Holders, func(holder Published) bool {
		return holder.Reference == reference
	})
}

// Members returns the holders that may serve the identity, ordered by logical cluster and name.
func (resolution Resolution) Members() []Published {
	var members []Published
	for _, holder := range resolution.Holders {
		if resolution.State.IsMember(holder.Reference, holder.Proof) {
			members = append(members, holder)
		}
	}
	return members
}

// IndexedHolders returns a ListFunc that reads the holders of one kind
// from the informer of this shard and from the informer of the cache server.
// The copy of a holder on this shard wins over its replicated copy.
// global may be nil when there is one informer only.
func IndexedHolders(local, global cache.Indexer, indexName string, adapt func(obj any) (Holder, error)) ListFunc {
	return func(identityHash string) ([]Holder, error) {
		var holders []Holder
		for _, indexer := range []cache.Indexer{local, global} {
			if indexer == nil {
				continue
			}
			objs, err := indexer.ByIndex(indexName, identityHash)
			if err != nil {
				return nil, fmt.Errorf("reading index %s: %w", indexName, err)
			}
			for _, obj := range objs {
				holder, err := adapt(obj)
				if err != nil {
					return nil, err
				}
				reference := holder.Reference()
				if slices.ContainsFunc(holders, func(seen Holder) bool {
					return seen.Reference() == reference
				}) {
					continue
				}
				holders = append(holders, holder)
			}
		}
		return holders, nil
	}
}

// ErrNotSynced means the holders of an identity are not all known yet.
var ErrNotSynced = errors.New("informers of the identity holders are not synced")

// WhenSynced returns a ListFunc that fails with ErrNotSynced until every informer is synced.
// Judging an identity by a part of its holders could miss a newer statement or a transition.
func WhenSynced(list ListFunc, synced ...func() bool) ListFunc {
	return func(identityHash string) ([]Holder, error) {
		for _, hasSynced := range synced {
			if !hasSynced() {
				return nil, ErrNotSynced
			}
		}
		return list(identityHash)
	}
}
