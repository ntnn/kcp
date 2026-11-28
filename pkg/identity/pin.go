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
	"bytes"
	"crypto/ed25519"
	"fmt"
)

// Pin is what a consumer remembers of an identity it accepted.
// A later state is accepted only when it extends the pin,
// so a consumer is not moved back to an older state or over to another anchor.
type Pin struct {
	Anchor ed25519.PublicKey
	// ChainLength and LastTransition name the end of the chain: its length
	// and the digest of its last transition, empty without one.
	ChainLength    int
	LastTransition string
	Generation     int64
	// Statement is the digest of the statement in force, empty without one.
	Statement string
	// RecoveryCounter is the counter of the recovery the anchor comes from, zero without one.
	RecoveryCounter int64
}

// PinOf returns the pin for a valid state.
func PinOf(state State) (Pin, error) {
	if !state.Valid() {
		return Pin{}, fmt.Errorf("identity %q is not valid", state.IdentityHash)
	}

	pin := Pin{
		Anchor:      state.Anchor,
		ChainLength: len(state.Chain),
		Generation:  state.Generation,
	}
	if state.Recovery != nil {
		pin.RecoveryCounter = state.Recovery.Counter
	}
	if len(state.Chain) > 0 {
		digest, err := state.Chain[len(state.Chain)-1].Digest()
		if err != nil {
			return Pin{}, fmt.Errorf("pinning the last transition: %w", err)
		}
		pin.LastTransition = digest
		pin.Statement = digest
	}
	if state.Current != nil {
		digest, err := state.Current.Digest()
		if err != nil {
			return Pin{}, fmt.Errorf("pinning the current statement: %w", err)
		}
		pin.Statement = digest
	}
	return pin, nil
}

// Head is the end of a valid state in the form a pin is compared with.
// It is computed once per state, so that a pin can be checked on every request.
type Head struct {
	// Pin is the pin a consumer that accepts the state keeps.
	Pin Pin
	// transitions are the digests of the chain, in order.
	transitions []string
}

// HeadOf returns the head of a valid state.
func HeadOf(state State) (Head, error) {
	pin, err := PinOf(state)
	if err != nil {
		return Head{}, err
	}
	head := Head{
		Pin:         pin,
		transitions: make([]string, 0, len(state.Chain)),
	}
	for _, transition := range state.Chain {
		digest, err := transition.Digest()
		if err != nil {
			return Head{}, fmt.Errorf("digesting a transition: %w", err)
		}
		head.transitions = append(head.transitions, digest)
	}
	return head, nil
}

// Extends reports whether a consumer that accepted pin may accept the state of the head.
func (head Head) Extends(pin Pin) bool {
	next := head.Pin

	// Only a recovery moves the anchor, and only a newer one.
	if next.RecoveryCounter != pin.RecoveryCounter {
		return next.RecoveryCounter > pin.RecoveryCounter
	}
	if !bytes.Equal(next.Anchor, pin.Anchor) {
		return false
	}

	if pin.ChainLength < 0 || next.ChainLength < pin.ChainLength {
		return false
	}
	if pin.ChainLength > 0 && head.transitions[pin.ChainLength-1] != pin.LastTransition {
		return false
	}

	if next.Generation != pin.Generation {
		return next.Generation > pin.Generation
	}
	return next.Statement == pin.Statement
}

// Extends reports whether a consumer that accepted pin may accept state.
func Extends(pin Pin, state State) bool {
	head, err := HeadOf(state)
	if err != nil {
		return false
	}
	return head.Extends(pin)
}
