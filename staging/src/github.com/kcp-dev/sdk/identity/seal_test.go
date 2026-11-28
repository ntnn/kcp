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
	"crypto/rand"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSealPlatform(t *testing.T) {
	t.Parallel()

	chain := newChain(t, 1)
	recovery, err := NewRecovery(chain[1], keyDigests(9)[0], []HolderReference{holderRef("a")})
	require.NoError(t, err)
	recoverySeal, err := RecoverySeal(digestOf(t, chain[0]), recovery)
	require.NoError(t, err)
	certification, err := CertificationSeal(legacyHash, chain[0])
	require.NoError(t, err)

	log, first, err := NewPlatformLog(rand.Reader)
	require.NoError(t, err)
	platform, err := VerifyPlatform(log)
	require.NoError(t, err)
	assert.Zero(t, platform.Sequence)

	sealed, second, err := SealPlatform(log, first, rand.Reader, recoverySeal)
	require.NoError(t, err)
	require.Len(t, log.Events, 1, "the log given is not changed")
	sealed, third, err := SealPlatform(sealed, second, rand.Reader, certification)
	require.NoError(t, err)
	assert.NotEqual(t, second, third, "every event commits to a new key")

	platform, err = VerifyPlatform(sealed)
	require.NoError(t, err)
	assert.Equal(t, int64(2), platform.Sequence)
	position, applied := platform.recovery(digestOf(t, chain[0]), 2, digestOf(t, recovery))
	assert.True(t, applied)
	assert.Equal(t, int64(1), position)
	assert.Len(t, platform.certifications(legacyHash), 1)

	// The recovery event the seal authorises is applied to the log of the identity.
	state, err := Verify(digestOf(t, chain[0]), Log{Events: append(chain, recovery)}, platform)
	require.NoError(t, err)
	assert.Equal(t, int64(2), state.Sequence)
	assert.Equal(t, keyDigests(9), state.NextKeyDigests)

	cases := map[string]struct {
		log     Log
		key     []byte
		seals   []Seal
		wantErr error
	}{
		// S14: a used key does not sign another event through this function.
		"a used key": {
			log:     sealed,
			key:     second,
			wantErr: ErrPlatformKey,
		},
		"a key of somebody else": {
			log:     sealed,
			key:     first,
			wantErr: ErrPlatformKey,
		},
		"a forked log": {
			log:     Log{Events: sealed.Events[:1], Fork: []Event{sealed.Events[1], forkOf(t, log, first)}},
			key:     second,
			wantErr: ErrBadFork,
		},
		"a seal that is not valid": {
			log:     sealed,
			key:     third,
			seals:   []Seal{{Type: SealRecovery, IdentityHash: "short", Sequence: 1, Digest: strings.Repeat("ab", 32)}},
			wantErr: ErrInvalidEvent,
		},
		"an empty log": {
			key:     first,
			wantErr: ErrEmptyLog,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			_, _, err := SealPlatform(cas.log, cas.key, rand.Reader, cas.seals...)
			require.ErrorIs(t, err, cas.wantErr)
		})
	}
}

// forkOf returns a second event that follows the last event of log, signed by key.
func forkOf(t *testing.T, log Log, key []byte) Event {
	t.Helper()
	other, _, err := SealPlatform(log, key, rand.Reader, Seal{
		Type:         SealCertification,
		IdentityHash: legacyHash,
		Digest:       strings.Repeat("cd", 32),
	})
	require.NoError(t, err)
	return other.Events[len(other.Events)-1]
}

func TestNewRecovery(t *testing.T) {
	t.Parallel()

	chain := newChain(t, 2)
	members := []HolderReference{holderRef("b"), holderRef("a")}

	recovery, err := NewRecovery(chain[0], keyDigests(9)[0], members)
	require.NoError(t, err)
	assert.Equal(t, int64(1), recovery.Recovery.Sequence, "it replaces the event after the one it follows")
	assert.Equal(t, digestOf(t, chain[0]), recovery.Recovery.Previous)
	assert.Equal(t, members, recovery.Recovery.Members)

	_, err = NewRecovery(Event{}, keyDigests(9)[0], members)
	require.ErrorIs(t, err, ErrMalformedEvent)

	_, err = RecoverySeal(legacyHash, chain[0])
	require.ErrorIs(t, err, ErrMalformedEvent)
	_, err = CertificationSeal(legacyHash, chain[1])
	require.ErrorIs(t, err, ErrMalformedEvent)
}
