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
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
)

// HKDF info strings of the keys derived from the key of a legacy identity.
// Changing one changes the log of every legacy identity.
const (
	legacyInfoInception    = "kcp.io/identity/v1/legacy/inception"
	legacyInfoNext         = "kcp.io/identity/v1/legacy/next"
	legacyInfoSharedMember = "kcp.io/identity/v1/legacy/shared-member"
)

// LegacyKeys are the keys derived from the key of a legacy identity.
// Every holder of that key derives the same.
type LegacyKeys struct {
	// Inception signs the inception event.
	Inception ed25519.PrivateKey
	// Next is the key the inception event commits to.
	Next ed25519.PrivateKey
	// SharedMember signs the shared member proof of a holder.
	SharedMember ed25519.PrivateKey
}

// DeriveLegacy derives the keys of a legacy identity from its key,
// the value of the "key" entry of its secret.
func DeriveLegacy(key []byte) (LegacyKeys, error) {
	if len(key) == 0 {
		return LegacyKeys{}, errors.New("deriving legacy keys: key is empty")
	}

	inception, err := deriveKey(key, legacyInfoInception)
	if err != nil {
		return LegacyKeys{}, err
	}
	next, err := deriveKey(key, legacyInfoNext)
	if err != nil {
		return LegacyKeys{}, err
	}
	sharedMember, err := deriveKey(key, legacyInfoSharedMember)
	if err != nil {
		return LegacyKeys{}, err
	}
	return LegacyKeys{
		Inception:    inception,
		Next:         next,
		SharedMember: sharedMember,
	}, nil
}

func deriveKey(key []byte, info string) (ed25519.PrivateKey, error) {
	seed, err := hkdf.Key(sha256.New, key, nil, info, ed25519.SeedSize)
	if err != nil {
		return nil, fmt.Errorf("deriving legacy key %s: %w", info, err)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// LegacyInception returns the inception event of the legacy identity with the key.
// It names no member and carries the shared member key,
// so every holder of the key starts the same log.
func LegacyInception(key []byte) (Event, error) {
	derived, err := DeriveLegacy(key)
	if err != nil {
		return Event{}, err
	}

	event, err := Sign(Event{Inception: &Inception{
		Version:         FormatVersion,
		Algorithm:       AlgorithmEd25519SHA256,
		PublicKey:       publicOf(derived.Inception),
		NextKeyDigests:  []string{KeyDigest(publicOf(derived.Next))},
		Members:         []HolderReference{},
		SharedMemberKey: publicOf(derived.SharedMember),
	}}, derived.Inception)
	if err != nil {
		return Event{}, fmt.Errorf("signing legacy inception event: %w", err)
	}
	return event, nil
}
