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
	"io"
	"slices"
)

// ErrPlatformKey reports a key that is not the key the platform log commits to.
var ErrPlatformKey = errors.New("the key is not the next key of the platform log")

// NewPlatformLog starts a platform log with keys from random.
// It returns the log and the key that signs the next event of it.
func NewPlatformLog(random io.Reader) (Log, ed25519.PrivateKey, error) {
	key, err := generateKey(random)
	if err != nil {
		return Log{}, nil, err
	}
	next, err := generateKey(random)
	if err != nil {
		return Log{}, nil, err
	}
	inception, err := Sign(Event{Inception: &Inception{
		Version:        FormatVersion,
		Algorithm:      AlgorithmEd25519SHA256,
		PublicKey:      publicOf(key),
		NextKeyDigests: []string{KeyDigest(publicOf(next))},
	}}, key)
	if err != nil {
		return Log{}, nil, err
	}
	return Log{Events: []Event{inception}}, next, nil
}

// SealPlatform appends an event with the seals to a platform log.
// key is the key the last event of the log commits to. The event commits to a new
// key from random: the log returned is signed on with the key returned.
// A forked log takes no event.
func SealPlatform(log Log, key ed25519.PrivateKey, random io.Reader, seals ...Seal) (Log, ed25519.PrivateKey, error) {
	platform, err := VerifyPlatform(log)
	if err != nil {
		return Log{}, nil, err
	}
	if platform.Forked {
		return Log{}, nil, fmt.Errorf("sealing in the platform log: %w", ErrBadFork)
	}
	head, err := log.Events[len(log.Events)-1].header()
	if err != nil {
		return Log{}, nil, err
	}
	if !slices.Contains(head.nextKeyDigests, KeyDigest(publicOf(key))) {
		return Log{}, nil, fmt.Errorf("sealing in the platform log: %w", ErrPlatformKey)
	}

	next, err := generateKey(random)
	if err != nil {
		return Log{}, nil, err
	}
	event, err := Sign(Event{Rotate: &Rotate{
		Version:        FormatVersion,
		Algorithm:      AlgorithmEd25519SHA256,
		Sequence:       platform.Sequence + 1,
		Previous:       platform.Head,
		PublicKey:      publicOf(key),
		NextKeyDigests: []string{KeyDigest(publicOf(next))},
		Seals:          seals,
	}}, key)
	if err != nil {
		return Log{}, nil, err
	}

	sealed := Log{Events: append(slices.Clone(log.Events), event)}
	if _, err := VerifyPlatform(sealed); err != nil {
		return Log{}, nil, err
	}
	return sealed, next, nil
}

// NewRecovery returns the recovery event that follows previous in the log of an identity:
// it replaces what the log holds after previous, names the members
// and commits to the key with the digest.
// It takes effect once a seal in the platform log authorises it, see RecoverySeal.
func NewRecovery(previous Event, nextKeyDigest string, members []HolderReference) (Event, error) {
	head, err := previous.header()
	if err != nil {
		return Event{}, err
	}
	digest, err := Digest(previous)
	if err != nil {
		return Event{}, err
	}
	return Event{Recovery: &Recovery{
		Version:        FormatVersion,
		Algorithm:      AlgorithmEd25519SHA256,
		Sequence:       head.sequence + 1,
		Previous:       digest,
		NextKeyDigests: []string{nextKeyDigest},
		Members:        slices.Clone(members),
	}}, nil
}

// RecoverySeal returns the seal that authorises a recovery event of the identity hash.
func RecoverySeal(hash string, recovery Event) (Seal, error) {
	if recovery.Recovery == nil {
		return Seal{}, fmt.Errorf("%w: not a recovery event", ErrMalformedEvent)
	}
	digest, err := Digest(recovery)
	if err != nil {
		return Seal{}, err
	}
	return Seal{
		Type:         SealRecovery,
		IdentityHash: hash,
		Sequence:     recovery.Recovery.Sequence,
		Digest:       digest,
	}, nil
}

// CertificationSeal returns the seal that ties the legacy identity hash to the
// log that starts with the inception event.
func CertificationSeal(hash string, inception Event) (Seal, error) {
	if inception.Inception == nil {
		return Seal{}, fmt.Errorf("%w: not an inception event", ErrMalformedEvent)
	}
	digest, err := Digest(inception)
	if err != nil {
		return Seal{}, err
	}
	return Seal{
		Type:         SealCertification,
		IdentityHash: hash,
		Digest:       digest,
	}, nil
}
