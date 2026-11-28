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
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVerify(t *testing.T) {
	t.Parallel()

	chain := newChain(t, 2)
	hash := digestOf(t, chain[0])

	state, err := Verify(hash, Log{Events: chain}, Platform{})
	require.NoError(t, err)

	assert.Equal(t, KindNative, state.Kind)
	assert.Equal(t, int64(2), state.Sequence)
	assert.Equal(t, digestOf(t, chain[2]), state.Head)
	assert.Equal(t, []HolderReference{holderRef("a")}, state.Members)
	assert.Equal(t, keyDigests(4), state.NextKeyDigests)
	assert.Empty(t, state.SharedMemberKey)
	assert.Zero(t, state.RecoverySeal)
	assert.True(t, state.Valid())
	assert.True(t, state.Names(holderRef("a")))
	assert.False(t, state.Names(holderRef("b")))
}

func TestVerify_refused(t *testing.T) {
	t.Parallel()

	withRotate := func(mutate func(*Rotate)) func(*testing.T) []Event {
		return func(t *testing.T) []Event {
			t.Helper()
			chain := newChain(t, 1)
			return append(chain, newRotate(t, chain[1], 3, []byte{4}, mutate))
		}
	}
	withInception := func(mutate func(*Inception)) func(*testing.T) []Event {
		return func(t *testing.T) []Event {
			t.Helper()
			return []Event{newInception(t, 1, []byte{2}, mutate)}
		}
	}
	manyMembers := make([]HolderReference, 0, MaxMembers+1)
	for index := range MaxMembers + 1 {
		manyMembers = append(manyMembers, holderRef(strconv.Itoa(index)))
	}

	cases := map[string]struct {
		events   func(*testing.T) []Event
		expected error
	}{
		"empty log": {
			events:   func(*testing.T) []Event { return nil },
			expected: ErrEmptyLog,
		},
		"event without a body": {
			events:   func(*testing.T) []Event { return []Event{{}} },
			expected: ErrMalformedEvent,
		},
		"first event is no inception": {
			events: func(t *testing.T) []Event {
				t.Helper()
				return newChain(t, 1)[1:]
			},
			expected: ErrBrokenChain,
		},
		"inception after the first event": {
			events: func(t *testing.T) []Event {
				t.Helper()
				chain := newChain(t, 1)
				return append(chain, chain[0])
			},
			expected: ErrBrokenChain,
		},
		"inception signed by another key": {
			events: func(t *testing.T) []Event {
				t.Helper()
				event := newInception(t, 1, []byte{2}, nil)
				other, _ := testKey(9)
				body := *event.Inception
				body.PublicKey = other
				event.Inception = &body
				return []Event{event}
			},
			expected: ErrBadSignature,
		},
		"skipped sequence number": {
			events:   withRotate(func(body *Rotate) { body.Sequence = 3 }),
			expected: ErrBrokenChain,
		},
		"repeated sequence number": {
			events:   withRotate(func(body *Rotate) { body.Sequence = 1 }),
			expected: ErrBrokenChain,
		},
		"digest of another previous event": {
			events: func(t *testing.T) []Event {
				t.Helper()
				chain := newChain(t, 1)
				return append(chain, newRotate(t, chain[1], 3, []byte{4}, func(body *Rotate) {
					body.Previous = digestOf(t, chain[0])
				}))
			},
			expected: ErrBrokenChain,
		},
		"event dropped from the middle": {
			events: func(t *testing.T) []Event {
				t.Helper()
				chain := newChain(t, 2)
				return []Event{chain[0], chain[2]}
			},
			expected: ErrBrokenChain,
		},
		"rotate reveals a key that was not committed": {
			events: func(t *testing.T) []Event {
				t.Helper()
				chain := newChain(t, 1)
				return append(chain, newRotate(t, chain[1], 9, []byte{4}, nil))
			},
			expected: ErrNotCommitted,
		},
		"rotate reveals the committed key but is signed by another": {
			events: func(t *testing.T) []Event {
				t.Helper()
				chain := newChain(t, 1)
				forged := newRotate(t, chain[1], 9, []byte{4}, func(body *Rotate) {
					body.PublicKey, _ = testKey(3)
				})
				return append(chain, forged)
			},
			expected: ErrBadSignature,
		},
		"rotate changed after signing": {
			events: func(t *testing.T) []Event {
				t.Helper()
				chain := newChain(t, 2)
				body := *chain[2].Rotate
				body.Members = []HolderReference{holderRef("attacker")}
				chain[2].Rotate = &body
				return chain
			},
			expected: ErrBadSignature,
		},
		// S23
		"inception with an unknown version": {
			events:   withInception(func(body *Inception) { body.Version = 2 }),
			expected: ErrUnknownVersion,
		},
		"inception with an unknown algorithm": {
			events:   withInception(func(body *Inception) { body.Algorithm = "ed448-sha512" }),
			expected: ErrUnknownAlgorithm,
		},
		"rotate with an unknown version": {
			events:   withRotate(func(body *Rotate) { body.Version = 0 }),
			expected: ErrUnknownVersion,
		},
		"rotate with an unknown algorithm": {
			events:   withRotate(func(body *Rotate) { body.Algorithm = "" }),
			expected: ErrUnknownAlgorithm,
		},
		"recovery with an unknown version": {
			events: func(t *testing.T) []Event {
				t.Helper()
				chain := newChain(t, 1)
				return append(chain, newRecovery(t, chain[1], []byte{9}, func(body *Recovery) {
					body.Version = 2
				}))
			},
			expected: ErrUnknownVersion,
		},
		// S24
		"more events than the maximum": {
			events: func(t *testing.T) []Event {
				t.Helper()
				return newChain(t, MaxEvents)
			},
			expected: ErrLimit,
		},
		"more members than the maximum": {
			events:   withRotate(func(body *Rotate) { body.Members = manyMembers }),
			expected: ErrLimit,
		},
		"more next key digests than the maximum": {
			events:   withRotate(func(body *Rotate) { body.NextKeyDigests = keyDigests(4, 5, 6, 7, 8) }),
			expected: ErrLimit,
		},
		"seal in the log of an identity": {
			events: withRotate(func(body *Rotate) {
				body.Seals = []Seal{{
					Type:         SealCertification,
					IdentityHash: legacyHash,
					Digest:       legacyHash,
				}}
			}),
			expected: ErrLimit,
		},
		// S25
		"rotate with an empty next key list": {
			events:   withRotate(func(body *Rotate) { body.NextKeyDigests = nil }),
			expected: ErrNoNextKey,
		},
		"inception with an empty next key list": {
			events:   withInception(func(body *Inception) { body.NextKeyDigests = []string{} }),
			expected: ErrNoNextKey,
		},
		"next key digest that is no digest": {
			events:   withRotate(func(body *Rotate) { body.NextKeyDigests = []string{"ABCD"} }),
			expected: ErrInvalidEvent,
		},
		"next key digest twice": {
			events:   withRotate(func(body *Rotate) { body.NextKeyDigests = keyDigests(4, 4) }),
			expected: ErrInvalidEvent,
		},
		"member twice": {
			events: withRotate(func(body *Rotate) {
				body.Members = []HolderReference{holderRef("a"), holderRef("a")}
			}),
			expected: ErrInvalidEvent,
		},
		"member without a cluster": {
			events: withRotate(func(body *Rotate) {
				body.Members = []HolderReference{{Resource: "apiexports", Name: "a"}}
			}),
			expected: ErrInvalidEvent,
		},
		"shared member key of the wrong size": {
			events:   withRotate(func(body *Rotate) { body.SharedMemberKey = []byte{1, 2, 3} }),
			expected: ErrInvalidEvent,
		},
		// S13
		"recovery without a seal": {
			events: func(t *testing.T) []Event {
				t.Helper()
				chain := newChain(t, 1)
				return append(chain, newRecovery(t, chain[1], []byte{9}, nil))
			},
			expected: ErrNotSealed,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			events := cas.events(t)
			hash := legacyHash
			if len(events) > 0 && events[0].Inception != nil {
				hash = digestOf(t, events[0])
			}

			_, err := Verify(hash, Log{Events: events}, Platform{})
			require.ErrorIs(t, err, cas.expected)
		})
	}
}

func TestVerify_limits(t *testing.T) {
	t.Parallel()

	chain := newChain(t, MaxEvents-1)
	members := make([]HolderReference, 0, MaxMembers)
	for index := range MaxMembers {
		members = append(members, holderRef(strconv.Itoa(index)))
	}
	chain[MaxEvents-1] = newRotate(t, chain[MaxEvents-2], MaxEvents, []byte{1, 2, 3, 4}, func(body *Rotate) {
		body.Members = members
	})

	state, err := Verify(digestOf(t, chain[0]), Log{Events: chain}, Platform{})
	require.NoError(t, err, "a log at every maximum verifies")
	assert.Equal(t, int64(MaxEvents-1), state.Sequence)
	assert.Len(t, state.Members, MaxMembers)
	assert.Len(t, state.NextKeyDigests, MaxNextKeyDigests)
}

func TestVerify_recovery(t *testing.T) {
	t.Parallel()

	shared, _ := testKey(50)
	inception := newInception(t, 1, []byte{2}, func(body *Inception) {
		body.SharedMemberKey = shared
	})
	hash := digestOf(t, inception)
	rotate := newRotate(t, inception, 2, []byte{3}, nil)
	recovery := newRecovery(t, rotate, []byte{9}, func(body *Recovery) {
		body.Members = []HolderReference{holderRef("b")}
	})
	after := newRotate(t, recovery, 9, []byte{10}, nil)
	log := Log{Events: []Event{inception, rotate, recovery, after}}

	t.Run("a sealed recovery is applied", func(t *testing.T) {
		t.Parallel()
		platform := newPlatform(t, certificationSeal(t, legacyHash, inception), recoverySeal(t, hash, recovery))

		state, err := Verify(hash, log, platform)
		require.NoError(t, err)
		assert.Equal(t, int64(3), state.Sequence)
		assert.Equal(t, int64(2), state.RecoverySeal, "the recovery seal is the second seal of the platform log")
		assert.Equal(t, []HolderReference{holderRef("b")}, state.Members)
		assert.Empty(t, state.SharedMemberKey, "a recovery drops the shared member key")
	})

	t.Run("a rotate after a recovery must reveal a key the recovery committed to", func(t *testing.T) {
		t.Parallel()
		platform := newPlatform(t, recoverySeal(t, hash, recovery))
		stolen := newRotate(t, recovery, 3, []byte{10}, nil)

		_, err := Verify(hash, Log{Events: []Event{inception, rotate, recovery, stolen}}, platform)
		require.ErrorIs(t, err, ErrNotCommitted)
	})

	t.Run("a seal for another identity does not authorise", func(t *testing.T) {
		t.Parallel()
		platform := newPlatform(t, recoverySeal(t, legacyHash, recovery))

		_, err := Verify(hash, log, platform)
		require.ErrorIs(t, err, ErrNotSealed)
	})

	t.Run("a seal for another position does not authorise", func(t *testing.T) {
		t.Parallel()
		seal := recoverySeal(t, hash, recovery)
		seal.Sequence++
		platform := newPlatform(t, seal)

		_, err := Verify(hash, log, platform)
		require.ErrorIs(t, err, ErrNotSealed)
	})

	t.Run("a seal for another event does not authorise", func(t *testing.T) {
		t.Parallel()
		other := newRecovery(t, rotate, []byte{8}, nil)
		platform := newPlatform(t, recoverySeal(t, hash, other))

		_, err := Verify(hash, log, platform)
		require.ErrorIs(t, err, ErrNotSealed)
	})

	// S15: the platform log orders recoveries. A log that stops before the one sealed
	// last is a replay of the state that recovery replaced.
	t.Run("a log from before the recovery sealed last is refused", func(t *testing.T) {
		t.Parallel()
		newer := newRecovery(t, recovery, []byte{8}, nil)
		platform := newPlatform(t, recoverySeal(t, hash, recovery), recoverySeal(t, hash, newer))

		_, err := Verify(hash, log, platform)
		require.ErrorIs(t, err, ErrRecoveryMissing, "a log with the older recovery only")
		_, err = Verify(hash, Log{Events: []Event{inception, rotate}}, platform)
		require.ErrorIs(t, err, ErrRecoveryMissing, "a log without any recovery")

		state, err := Verify(hash, Log{Events: []Event{inception, rotate, recovery, newer}}, platform)
		require.NoError(t, err)
		assert.Equal(t, int64(2), state.RecoverySeal)
	})

	t.Run("a certification seal does not authorise a recovery", func(t *testing.T) {
		t.Parallel()
		seal := recoverySeal(t, hash, recovery)
		seal.Type = SealCertification
		seal.Sequence = 0
		platform := newPlatform(t, seal)

		_, err := Verify(hash, log, platform)
		require.ErrorIs(t, err, ErrNotSealed)
	})
}

func TestVerify_legacy(t *testing.T) {
	t.Parallel()

	chain := newChain(t, 1)
	other := newInception(t, 60, []byte{61}, nil)
	recovery := newRecovery(t, chain[1], []byte{9}, nil)
	recovered := append(newChain(t, 1), recovery)

	cases := map[string]struct {
		events   []Event
		seals    []Seal
		expected Kind
		err      error
	}{
		"without a certification the log is unverified": {
			events:   chain,
			expected: KindUnverified,
		},
		"a certification of its inception event certifies the log": {
			events:   chain,
			seals:    []Seal{certificationSeal(t, legacyHash, chain[0])},
			expected: KindCertified,
		},
		"a certification sealed twice certifies the log": {
			events: chain,
			seals: []Seal{
				certificationSeal(t, legacyHash, chain[0]),
				certificationSeal(t, legacyHash, chain[0]),
			},
			expected: KindCertified,
		},
		"a certification of another hash leaves the log unverified": {
			events:   chain,
			seals:    []Seal{certificationSeal(t, digestOf(t, other), chain[0])},
			expected: KindUnverified,
		},
		// S18
		"a certification of another inception event refuses the log": {
			events: chain,
			seals:  []Seal{certificationSeal(t, legacyHash, other)},
			err:    ErrCertificationMismatch,
		},
		"two certifications refuse the log": {
			events: chain,
			seals: []Seal{
				certificationSeal(t, legacyHash, chain[0]),
				certificationSeal(t, legacyHash, other),
			},
			err: ErrConflictingCertification,
		},
		"a recovery sealed after two certifications confirms its chain": {
			events: recovered,
			seals: []Seal{
				certificationSeal(t, legacyHash, chain[0]),
				certificationSeal(t, legacyHash, other),
				recoverySeal(t, legacyHash, recovery),
			},
			expected: KindCertified,
		},
		"a recovery sealed before the last certification does not resolve the conflict": {
			events: recovered,
			seals: []Seal{
				certificationSeal(t, legacyHash, chain[0]),
				recoverySeal(t, legacyHash, recovery),
				certificationSeal(t, legacyHash, other),
			},
			err: ErrConflictingCertification,
		},
		"a recovery without a certification confirms its chain": {
			events:   recovered,
			seals:    []Seal{recoverySeal(t, legacyHash, recovery)},
			expected: KindCertified,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			state, err := Verify(legacyHash, Log{Events: cas.events}, newPlatform(t, cas.seals...))
			if cas.err != nil {
				require.ErrorIs(t, err, cas.err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, cas.expected, state.Kind)
		})
	}
}

// S8: a second rotate event signed by a used next key is a fork, the identity is invalid.
func TestVerify_fork(t *testing.T) {
	t.Parallel()

	chain := newChain(t, 1)
	hash := digestOf(t, chain[0])
	honest := newRotate(t, chain[1], 3, []byte{4}, nil)
	competing := newRotate(t, chain[1], 3, []byte{66}, func(body *Rotate) {
		body.Members = []HolderReference{holderRef("attacker")}
	})
	uncommitted := newRotate(t, chain[1], 9, []byte{4}, nil)
	otherInception := newInception(t, 60, []byte{61}, nil)

	cases := map[string]struct {
		hash     string
		log      Log
		sequence int64
		err      error
	}{
		"two rotate events at one position invalidate the identity": {
			hash: hash,
			log: Log{
				Events: chain,
				Fork:   []Event{honest, competing},
			},
			sequence: 1,
		},
		"two inception events invalidate a legacy identity": {
			hash:     legacyHash,
			log:      Log{Fork: []Event{chain[0], otherInception}},
			sequence: -1,
		},
		"two inception events are no evidence against a native identity": {
			hash: hash,
			log:  Log{Fork: []Event{chain[0], otherInception}},
			err:  ErrBadFork,
		},
		"one event is no fork": {
			hash: hash,
			log: Log{
				Events: chain,
				Fork:   []Event{honest},
			},
			err: ErrBadFork,
		},
		"one event twice is no fork": {
			hash: hash,
			log: Log{
				Events: chain,
				Fork:   []Event{honest, honest},
			},
			err: ErrBadFork,
		},
		"an event that does not verify is no evidence": {
			hash: hash,
			log: Log{
				Events: chain,
				Fork:   []Event{honest, uncommitted},
			},
			err: ErrBadFork,
		},
		"an event at another position is no evidence": {
			hash: hash,
			log: Log{
				Events: chain[:1],
				Fork:   []Event{chain[1], honest},
			},
			err: ErrBadFork,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			state, err := Verify(cas.hash, cas.log, Platform{})
			if cas.err != nil {
				require.ErrorIs(t, err, cas.err)
				return
			}
			require.NoError(t, err)
			assert.False(t, state.Valid(), "an identity with a fork is invalid")
			assert.Equal(t, cas.sequence, state.Sequence)
			assert.Len(t, state.Fork, 2, "the evidence is kept")
		})
	}
}

// S5: a shared member proof is bound to the identity and to one holder.
func TestVerifyShared(t *testing.T) {
	t.Parallel()

	shared, sharedPrivate := testKey(50)
	_, otherPrivate := testKey(51)
	inception := newInception(t, 1, []byte{2}, func(body *Inception) {
		body.Members = nil
		body.SharedMemberKey = shared
	})
	state, err := Verify(legacyHash, Log{Events: []Event{inception}}, Platform{})
	require.NoError(t, err)

	holder := holderRef("victim")
	proof, err := SignSharedMember(legacyHash, holder, sharedPrivate)
	require.NoError(t, err)
	otherHash, err := SignSharedMember(digestOf(t, inception), holder, sharedPrivate)
	require.NoError(t, err)
	otherKey, err := SignSharedMember(legacyHash, holder, otherPrivate)
	require.NoError(t, err)

	revoked := newRotate(t, inception, 2, []byte{3}, func(body *Rotate) {
		body.SharedMemberKey = nil
	})
	revokedState, err := Verify(legacyHash, Log{Events: []Event{inception, revoked}}, Platform{})
	require.NoError(t, err)

	cases := map[string]struct {
		state    State
		holder   HolderReference
		proof    SharedMemberProof
		expected error
	}{
		"the holder the proof was made for": {
			state:  state,
			holder: holder,
			proof:  proof,
		},
		"copied to a holder in another cluster": {
			state: state,
			holder: HolderReference{
				Group:    holder.Group,
				Resource: holder.Resource,
				Cluster:  "attacker",
				Name:     holder.Name,
			},
			proof:    proof,
			expected: ErrBadSignature,
		},
		"copied to a holder of another kind": {
			state: state,
			holder: HolderReference{
				Group:    "cache.kcp.io",
				Resource: "clustercachedresources",
				Cluster:  holder.Cluster,
				Name:     holder.Name,
			},
			proof:    proof,
			expected: ErrBadSignature,
		},
		"copied to a holder with another name": {
			state: state,
			holder: HolderReference{
				Group:    holder.Group,
				Resource: holder.Resource,
				Cluster:  holder.Cluster,
				Name:     "attacker",
			},
			proof:    proof,
			expected: ErrBadSignature,
		},
		"made for another identity": {
			state:    state,
			holder:   holder,
			proof:    otherHash,
			expected: ErrBadSignature,
		},
		"made with another key": {
			state:    state,
			holder:   holder,
			proof:    otherKey,
			expected: ErrBadSignature,
		},
		"without a signature": {
			state:    state,
			holder:   holder,
			expected: ErrBadSignature,
		},
		"after the shared member key was revoked": {
			state:    revokedState,
			holder:   holder,
			proof:    proof,
			expected: ErrNoSharedMemberKey,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			err := VerifyShared(cas.state, cas.holder, cas.proof)
			if cas.expected != nil {
				require.ErrorIs(t, err, cas.expected)
				return
			}
			require.NoError(t, err)
		})
	}
}
