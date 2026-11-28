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
)

var (
	// ErrNotMember means a holder neither has the master key of its identity nor is named by it,
	// or that nobody may serve the identity at the moment.
	ErrNotMember = errors.New("holder may not serve the identity")
	// ErrNeedsStatements means a holder can only be judged with the IdentityStatements feature gate.
	ErrNeedsStatements = errors.New("identity needs the IdentityStatements feature gate")
	// ErrPinned means the state of an identity does not extend what a consumer accepted before:
	// it is older, or it starts from another anchor without a newer recovery.
	ErrPinned = errors.New("state of the identity does not extend the pin of the consumer")
)

// Serving tells the paths that serve an identity whether a holder may serve it.
//
// With the IdentityStatements feature gate on, the resolver decides by signature.
// With the gate off the holders of the old model are served as before,
// and a holder that only signatures could vouch for is not served at all.
// The zero value and a nil Serving behave like the gate being off.
type Serving struct {
	resolver *Resolver
	enabled  func() bool
}

// NewServing returns a Serving that asks the resolver while enabled reports true.
func NewServing(resolver *Resolver, enabled func() bool) *Serving {
	return &Serving{
		resolver: resolver,
		enabled:  enabled,
	}
}

// Enabled reports whether membership is decided by signature.
func (serving *Serving) Enabled() bool {
	return serving != nil && serving.resolver != nil && serving.enabled != nil && serving.enabled()
}

// Check returns nil when the holder may serve its identity.
// ErrNotMember and ErrNeedsStatements say that it may not;
// any other error means the question cannot be answered now.
func (serving *Serving) Check(holder Holder) error {
	if !serving.Enabled() {
		return checkWithoutStatements(holder)
	}
	return serving.check(holder.IdentityHash(), holder.Reference())
}

// CheckBound returns nil when what a consumer bound from the holder at the reference may still be served.
// The caller has no holder object, only the location, the identity hash it bound with
// and the pin it kept, nil when it kept none.
//
// A holder that exists must be a member, and the state of the identity must extend the pin.
// A holder that is gone is not judged:
// the consumer keeps what it bound, as it did before signed identities,
// and a holder that does not exist cannot change it any more.
// With the gate off CheckBound always returns nil: the caller keeps the checks it had.
func (serving *Serving) CheckBound(identityHash string, reference HolderReference, pin *Pin) error {
	if !serving.Enabled() {
		return nil
	}
	resolution, err := serving.resolver.Resolve(identityHash)
	if err != nil {
		return fmt.Errorf("resolving identity %q: %w", identityHash, err)
	}
	if !resolution.Holds(reference) {
		return nil
	}
	if err := notMember(resolution, identityHash, reference); err != nil {
		return err
	}
	if pin != nil && !resolution.Head.Extends(*pin) {
		return fmt.Errorf("identity %q: %w", identityHash, ErrPinned)
	}
	return nil
}

// Pin returns the pin a consumer keeps after it accepted the current state of the identity.
// current is the pin the consumer has, nil for a consumer that accepts the identity for the first time.
// It returns ErrPinned when the state does not extend current, and ErrNotMember while nobody may serve the identity.
// With the gate off the consumer keeps what it has.
func (serving *Serving) Pin(identityHash string, current *Pin) (*Pin, error) {
	if !serving.Enabled() {
		return current, nil
	}
	resolution, err := serving.resolver.Resolve(identityHash)
	if err != nil {
		return nil, fmt.Errorf("resolving identity %q: %w", identityHash, err)
	}
	if resolution.Head == nil {
		return nil, fmt.Errorf("identity %q is not valid: %w", identityHash, ErrNotMember)
	}
	if current != nil && !resolution.Head.Extends(*current) {
		return nil, fmt.Errorf("identity %q: %w", identityHash, ErrPinned)
	}
	return &resolution.Head.Pin, nil
}

func (serving *Serving) check(identityHash string, reference HolderReference) error {
	resolution, err := serving.resolver.Resolve(identityHash)
	if err != nil {
		return fmt.Errorf("resolving identity %q: %w", identityHash, err)
	}
	return notMember(resolution, identityHash, reference)
}

// notMember returns nil when the holder at the reference is a member, and why it is not otherwise.
func notMember(resolution Resolution, identityHash string, reference HolderReference) error {
	if resolution.IsMember(reference) {
		return nil
	}
	if resolution.State.Invalid != "" {
		return fmt.Errorf("identity %q is not valid, %s: %w", identityHash, resolution.State.Invalid, ErrNotMember)
	}
	return fmt.Errorf("%s %s|%s is no member of identity %q: %w", reference.Resource, reference.Cluster, reference.Name, identityHash, ErrNotMember)
}

// checkWithoutStatements refuses the holders that only signatures could vouch for.
// What is left is judged by the caller as it was before signed identities.
func checkWithoutStatements(holder Holder) error {
	if holder.IdentitySpec().Hash != "" {
		return fmt.Errorf("%s joined its identity by hash: %w", holder.GetName(), ErrNeedsStatements)
	}
	status := holder.IdentityStatus()
	if status != nil && len(status.Anchor) == ed25519.PublicKeySize && NativeHash(status.Anchor) == holder.IdentityHash() {
		return fmt.Errorf("%s has an identity without a legacy key: %w", holder.GetName(), ErrNeedsStatements)
	}
	return nil
}
