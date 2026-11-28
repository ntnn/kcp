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
)

func TestVerifyPlatform(t *testing.T) {
	t.Parallel()

	chain := newChain(t, 1)
	recovery := newRecovery(t, chain[1], []byte{9}, nil)
	first := recoverySeal(t, legacyHash, recovery)
	second := certificationSeal(t, legacyHash, chain[0])
	log := newPlatformLog(t, first, second, first)

	platform, err := VerifyPlatform(log)
	require.NoError(t, err)

	assert.Equal(t, digestOf(t, log.Events[0]), platform.Hash)
	assert.Equal(t, int64(3), platform.Sequence)
	assert.Equal(t, digestOf(t, log.Events[3]), platform.Head)
	assert.False(t, platform.Forked)

	position, sealed := platform.recovery(legacyHash, 2, digestOf(t, recovery))
	assert.True(t, sealed)
	assert.Equal(t, int64(3), position, "of two seals of one recovery the last counts")

	_, sealed = platform.recovery(legacyHash, 3, digestOf(t, recovery))
	assert.False(t, sealed)

	assert.Equal(t, []certification{{
		digest: digestOf(t, chain[0]),
		seal:   2,
	}}, platform.certifications(legacyHash))
	assert.Empty(t, platform.certifications(digestOf(t, chain[0])))
}

func TestVerifyPlatform_zero(t *testing.T) {
	t.Parallel()

	var platform Platform
	_, sealed := platform.recovery(legacyHash, 1, legacyHash)
	assert.False(t, sealed, "a platform without a log seals nothing")
	assert.Empty(t, platform.certifications(legacyHash))
}

// S14: a second event signed by a used platform key forks the platform log.
// Nothing sealed at or after the fork is applied.
func TestVerifyPlatform_fork(t *testing.T) {
	t.Parallel()

	chain := newChain(t, 1)
	before := certificationSeal(t, legacyHash, chain[0])
	log := newPlatformLog(t, before)
	head := log.Events[len(log.Events)-1]

	recovery := newRecovery(t, chain[1], []byte{9}, nil)
	honest := newRotate(t, head, platformSeed+2, []byte{platformSeed + 3}, func(body *Rotate) {
		body.Seals = []Seal{recoverySeal(t, legacyHash, recovery)}
	})
	stolen := newRotate(t, head, platformSeed+2, []byte{66}, func(body *Rotate) {
		body.Seals = []Seal{certificationSeal(t, legacyHash, recovery)}
	})
	log.Fork = []Event{honest, stolen}

	platform, err := VerifyPlatform(log)
	require.NoError(t, err)

	assert.True(t, platform.Forked)
	assert.Equal(t, int64(1), platform.Sequence, "the head is the last event before the fork")
	assert.Len(t, platform.certifications(legacyHash), 1, "a seal before the fork is applied")
	_, sealed := platform.recovery(legacyHash, 2, digestOf(t, recovery))
	assert.False(t, sealed, "a seal at the fork is not applied")
}

func TestVerifyPlatform_refused(t *testing.T) {
	t.Parallel()

	chain := newChain(t, 1)
	base := newPlatformLog(t)
	manySeals := make([]Seal, MaxPlatformSeals+1)
	for index := range manySeals {
		manySeals[index] = certificationSeal(t, legacyHash, chain[0])
	}
	withSeals := func(seals ...Seal) Log {
		return Log{Events: []Event{
			base.Events[0],
			newRotate(t, base.Events[0], platformSeed+1, []byte{platformSeed + 2}, func(body *Rotate) {
				body.Seals = seals
			}),
		}}
	}

	cases := map[string]struct {
		log      Log
		expected error
	}{
		"empty log": {
			log:      Log{},
			expected: ErrEmptyLog,
		},
		"recovery event": {
			log: Log{Events: []Event{
				base.Events[0],
				newRecovery(t, base.Events[0], []byte{9}, nil),
			}},
			expected: ErrInvalidEvent,
		},
		"forked inception event": {
			log: Log{Fork: []Event{
				base.Events[0],
				newInception(t, 60, []byte{61}, nil),
			}},
			expected: ErrBadFork,
		},
		"event signed by a key that was not committed": {
			log: Log{Events: []Event{
				base.Events[0],
				newRotate(t, base.Events[0], 9, []byte{10}, nil),
			}},
			expected: ErrNotCommitted,
		},
		"more seals than the maximum": {
			log:      withSeals(manySeals...),
			expected: ErrLimit,
		},
		"seal of an unknown type": {
			log: withSeals(Seal{
				Type:         "delegation",
				IdentityHash: legacyHash,
				Digest:       legacyHash,
			}),
			expected: ErrInvalidEvent,
		},
		"seal with a hash that is no digest": {
			log: withSeals(Seal{
				Type:         SealCertification,
				IdentityHash: "root",
				Digest:       legacyHash,
			}),
			expected: ErrInvalidEvent,
		},
		"recovery seal for the inception event": {
			log: withSeals(Seal{
				Type:         SealRecovery,
				IdentityHash: legacyHash,
				Digest:       legacyHash,
			}),
			expected: ErrInvalidEvent,
		},
		"certification seal with a sequence number": {
			log: withSeals(Seal{
				Type:         SealCertification,
				IdentityHash: legacyHash,
				Sequence:     1,
				Digest:       legacyHash,
			}),
			expected: ErrInvalidEvent,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			_, err := VerifyPlatform(cas.log)
			require.ErrorIs(t, err, cas.expected)
		})
	}
}
