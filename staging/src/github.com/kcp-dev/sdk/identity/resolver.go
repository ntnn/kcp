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
	"fmt"
	"slices"
	"strings"
	"sync"
)

// Lookup returns the holders of one kind whose status claims the identity hash.
// The claim is not trusted: the resolver verifies what it returns.
type Lookup func(hash string) ([]Holder, error)

// Resolver tells the state of an identity and which holders are its members.
// It verifies the log, recoveries, certification and shared member proofs itself
// and reads no condition of a holder.
type Resolver struct {
	// platform returns the platform log as the shard has it now.
	platform func() Platform

	// mu protects lookups and resolved.
	mu      sync.RWMutex
	lookups []Lookup
	// resolved holds the last resolution per identity,
	// reused while holders and platform log are unchanged.
	resolved map[string]resolved
}

// resolved is a resolution and what it was computed from.
type resolved struct {
	fingerprint string
	resolution  Resolution
}

// NewResolver returns a resolver without holder kinds.
// platform returns the verified platform log, nil stands for a shard without one.
func NewResolver(platform func() Platform) *Resolver {
	if platform == nil {
		platform = func() Platform { return Platform{} }
	}
	return &Resolver{
		platform: platform,
		resolved: map[string]resolved{},
	}
}

// Register adds a kind of holder to resolve identities from.
func (resolver *Resolver) Register(lookup Lookup) {
	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	resolver.lookups = append(resolver.lookups, lookup)
}

// Platform returns the platform log the resolver verifies against.
func (resolver *Resolver) Platform() Platform {
	return resolver.platform()
}

// Resolution is the verified state of one identity.
type Resolution struct {
	Hash string
	// Log is the one log the holders of the identity agree on.
	// It is shared between callers and must not be changed.
	Log Log
	// State is what Log says. It is the zero value when Err is set or Unlogged is true.
	State State
	// Err tells why the log cannot be used, nil when it verifies.
	Err error
	// Unlogged tells that this is a legacy identity without a log on any holder
	// and without a seal in the platform log. It works as it does without logs:
	// a holder is a member when its own secret gave it the hash.
	Unlogged bool

	// members holds the holders that are members, sorted by cluster then name.
	members []HolderReference
	// stored holds the digests of the events each holder has in its status.
	stored map[HolderReference]map[string]bool
}

// Valid tells whether the identity may be served.
func (resolution Resolution) Valid() bool {
	if resolution.Unlogged {
		return true
	}
	return resolution.Err == nil && resolution.State.Valid()
}

// IsMember tells whether holder serves the identity.
func (resolution Resolution) IsMember(holder HolderReference) bool {
	return slices.Contains(resolution.members, holder)
}

// Holds tells whether the status of holder has the event with the digest.
// It says what a holder stores, not what is true of the identity.
func (resolution Resolution) Holds(holder HolderReference, digest string) bool {
	return resolution.stored[holder][digest]
}

// Members returns the holders that serve the identity, sorted by cluster then name.
func (resolution Resolution) Members() []HolderReference {
	return slices.Clone(resolution.members)
}

// Resolve returns the verified state of the identity hash.
// The error reports a failed lookup; an identity that does not verify
// is a resolution that is not valid.
func (resolver *Resolver) Resolve(hash string) (Resolution, error) {
	holders, err := resolver.holders(hash)
	if err != nil {
		return Resolution{}, fmt.Errorf("resolving identity %s: %w", hash, err)
	}
	platform := resolver.platform()
	fingerprint := fingerprintOf(holders, platform)

	resolver.mu.RLock()
	known, found := resolver.resolved[hash]
	resolver.mu.RUnlock()
	if found && known.fingerprint == fingerprint {
		return known.resolution, nil
	}

	resolution := ResolveHolders(hash, holders, platform)

	resolver.mu.Lock()
	defer resolver.mu.Unlock()
	if len(holders) == 0 {
		delete(resolver.resolved, hash)
		return resolution, nil
	}
	resolver.resolved[hash] = resolved{
		fingerprint: fingerprint,
		resolution:  resolution,
	}
	return resolution, nil
}

// holders returns the holders of every kind that claim hash.
func (resolver *Resolver) holders(hash string) ([]Holder, error) {
	resolver.mu.RLock()
	lookups := slices.Clone(resolver.lookups)
	resolver.mu.RUnlock()

	var holders []Holder
	for _, lookup := range lookups {
		found, err := lookup(hash)
		if err != nil {
			return nil, err
		}
		for _, holder := range found {
			if holder.IdentityHash() == hash {
				holders = append(holders, holder)
			}
		}
	}
	return holders, nil
}

// ResolveHolders returns the verified state of the identity hash from the holders given.
// It is what Resolve computes, for a caller that keeps track of the holders itself.
// Holders whose status claims another hash must be left out by the caller.
func ResolveHolders(hash string, holders []Holder, platform Platform) Resolution {
	resolution := Resolution{
		Hash:   hash,
		stored: map[HolderReference]map[string]bool{},
	}

	logs := make([]Log, 0, len(holders))
	logged := false
	for _, holder := range holders {
		log := LogFromStatus(holder.Status())
		logged = logged || len(log.Events) > 0 || len(log.Fork) > 0
		logs = append(logs, log)

		digests := map[string]bool{}
		for _, event := range log.Events {
			if digest, err := Digest(event); err == nil {
				digests[digest] = true
			}
		}
		resolution.stored[holder.Reference()] = digests
	}
	resolution.Log = Merge(hash, platform, logs...)

	if len(resolution.Log.Events) == 0 && len(resolution.Log.Fork) == 0 {
		if logged || platform.seals(hash) {
			resolution.Err = ErrEmptyLog
			return resolution
		}
		resolution.Unlogged = true
		for _, holder := range holders {
			// A holder that joins by hash never had the secret of the identity.
			// It gets the hash in its status only from a log that names it.
			if holder.Spec().Hash == "" {
				resolution.members = append(resolution.members, holder.Reference())
			}
		}
		resolution.members = sortedReferences(resolution.members)
		return resolution
	}

	resolution.State, resolution.Err = Verify(hash, resolution.Log, platform)
	if resolution.Err != nil {
		resolution.State = State{}
		return resolution
	}
	if !resolution.State.Valid() {
		return resolution
	}

	for _, holder := range holders {
		if isMember(resolution.State, holder) {
			resolution.members = append(resolution.members, holder.Reference())
		}
	}
	resolution.members = sortedReferences(resolution.members)
	return resolution
}

// isMember tells whether the last event names holder,
// or holder proves that it has the shared member key.
func isMember(state State, holder Holder) bool {
	reference := holder.Reference()
	if state.Names(reference) {
		return true
	}
	status := holder.Status()
	if status == nil || status.SharedMemberProof == nil {
		return false
	}
	proof := SharedMemberProof{Signature: status.SharedMemberProof.Signature}
	return VerifyShared(state, reference, proof) == nil
}

// sortedReferences returns references without duplicates, sorted by cluster then name.
func sortedReferences(references []HolderReference) []HolderReference {
	slices.SortFunc(references, func(a, b HolderReference) int {
		return cmp.Or(
			cmp.Compare(a.Cluster, b.Cluster),
			cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.Group, b.Group),
			cmp.Compare(a.Resource, b.Resource),
		)
	})
	return slices.Compact(references)
}

// fingerprintOf names what a resolution is computed from:
// every holder at its revision and the head of the platform log.
func fingerprintOf(holders []Holder, platform Platform) string {
	parts := make([]string, 0, len(holders)+1)
	for _, holder := range holders {
		reference := holder.Reference()
		meta := holder.Meta()
		parts = append(parts, strings.Join([]string{
			reference.Group,
			reference.Resource,
			reference.Cluster,
			reference.Name,
			string(meta.GetUID()),
			meta.GetResourceVersion(),
		}, "/"))
	}
	slices.Sort(parts)
	parts = append(parts, fmt.Sprintf("%s/%d/%t", platform.Head, platform.sealCount, platform.Forked))
	return strings.Join(parts, "\n")
}
