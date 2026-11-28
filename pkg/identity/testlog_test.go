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
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// legacyHash stands for the hash of a legacy identity: it is no digest of an inception event.
var legacyHash = strings.Repeat("ab", 32)

// holderRef returns a holder reference that differs per name.
func holderRef(name string) HolderReference {
	return HolderReference{
		Group:    "apis.kcp.io",
		Resource: "apiexports",
		Cluster:  "cluster-" + name,
		Name:     name,
	}
}

func digestOf(t *testing.T, event Event) string {
	t.Helper()
	digest, err := Digest(event)
	require.NoError(t, err)
	return digest
}

func keyDigests(seeds ...byte) []string {
	digests := make([]string, 0, len(seeds))
	for _, seed := range seeds {
		public, _ := testKey(seed)
		digests = append(digests, KeyDigest(public))
	}
	return digests
}

// newInception returns an inception event signed by the key of seed
// that commits to the keys of next. mutate changes the body before it is signed.
func newInception(t *testing.T, seed byte, next []byte, mutate func(*Inception)) Event {
	t.Helper()
	public, private := testKey(seed)
	body := &Inception{
		Version:        FormatVersion,
		Algorithm:      AlgorithmEd25519SHA256,
		PublicKey:      public,
		NextKeyDigests: keyDigests(next...),
		Members:        []HolderReference{holderRef("a")},
	}
	if mutate != nil {
		mutate(body)
	}
	event, err := Sign(Event{Inception: body}, private)
	require.NoError(t, err)
	return event
}

// newRotate returns a rotate event that follows previous, reveals and is signed by
// the key of seed and commits to the keys of next.
func newRotate(t *testing.T, previous Event, seed byte, next []byte, mutate func(*Rotate)) Event {
	t.Helper()
	head, err := previous.header()
	require.NoError(t, err)
	public, private := testKey(seed)
	body := &Rotate{
		Version:         FormatVersion,
		Algorithm:       AlgorithmEd25519SHA256,
		Sequence:        head.sequence + 1,
		Previous:        digestOf(t, previous),
		PublicKey:       public,
		NextKeyDigests:  keyDigests(next...),
		Members:         head.members,
		SharedMemberKey: head.sharedMemberKey,
	}
	if mutate != nil {
		mutate(body)
	}
	event, err := Sign(Event{Rotate: body}, private)
	require.NoError(t, err)
	return event
}

// newRecovery returns a recovery event that follows previous and commits to the keys of next.
func newRecovery(t *testing.T, previous Event, next []byte, mutate func(*Recovery)) Event {
	t.Helper()
	head, err := previous.header()
	require.NoError(t, err)
	body := &Recovery{
		Version:        FormatVersion,
		Algorithm:      AlgorithmEd25519SHA256,
		Sequence:       head.sequence + 1,
		Previous:       digestOf(t, previous),
		NextKeyDigests: keyDigests(next...),
		Members:        head.members,
	}
	if mutate != nil {
		mutate(body)
	}
	return Event{Recovery: body}
}

// newChain returns an inception event followed by rotations rotate events.
// The event at position i is signed by the key of seed i+1.
func newChain(t *testing.T, rotations int) []Event {
	t.Helper()
	events := []Event{newInception(t, 1, []byte{2}, nil)}
	for position := 1; position <= rotations; position++ {
		seed := byte(position + 1)
		events = append(events, newRotate(t, events[position-1], seed, []byte{seed + 1}, nil))
	}
	return events
}

func recoverySeal(t *testing.T, hash string, recovery Event) Seal {
	t.Helper()
	return Seal{
		Type:         SealRecovery,
		IdentityHash: hash,
		Sequence:     recovery.Recovery.Sequence,
		Digest:       digestOf(t, recovery),
	}
}

func certificationSeal(t *testing.T, hash string, inception Event) Seal {
	t.Helper()
	return Seal{
		Type:         SealCertification,
		IdentityHash: hash,
		Digest:       digestOf(t, inception),
	}
}

// platformSeed is the first key seed of platform logs, apart from the seeds of identity logs.
const platformSeed = 200

// newPlatformLog returns a platform log with one rotate event per seal.
func newPlatformLog(t *testing.T, seals ...Seal) Log {
	t.Helper()
	events := make([]Event, 0, 1+len(seals))
	events = append(events, newInception(t, platformSeed, []byte{platformSeed + 1}, func(body *Inception) {
		body.Members = nil
	}))
	for position, seal := range seals {
		seed := byte(platformSeed + 1 + position)
		events = append(events, newRotate(t, events[position], seed, []byte{seed + 1}, func(body *Rotate) {
			body.Seals = []Seal{seal}
		}))
	}
	return Log{Events: events}
}

// newPlatform returns a verified platform log with one rotate event per seal.
func newPlatform(t *testing.T, seals ...Seal) Platform {
	t.Helper()
	platform, err := VerifyPlatform(newPlatformLog(t, seals...))
	require.NoError(t, err)
	return platform
}
