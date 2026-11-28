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

func TestExtends(t *testing.T) {
	t.Parallel()

	fix := newFixture(t)
	hash := fix.hash
	legacy := fix.legacyHash
	keys := fix.keys

	first := fix.transition(keys[0], keys[1], hash, 2, fix.owner)
	second := fix.transition(keys[1], keys[2], hash, 5, fix.owner)
	// Signed by the old master key after the transition: a chain that diverges at position 0.
	divergent := fix.transition(keys[0], keys[3], hash, 2, fix.owner)

	native := func(chain []SignedStatement, current *SignedStatement) []Record {
		return []Record{{Anchor: fix.anchor(), Chain: chain, Current: current}}
	}
	oneTransition := native([]SignedStatement{first}, new(fix.statement(keys[1], hash, 4, fix.owner)))
	recovered := func(counter int64) []Record {
		return []Record{{
			Anchor:   PublicKey(keys[4]),
			Recovery: fix.recovery(fix.platform, hash, counter, keys[4], fix.owner),
		}}
	}

	cases := map[string]struct {
		expected bool
		hash     string
		pinned   []Record
		offered  []Record
	}{
		"same state": {true, hash, oneTransition, oneTransition},
		"higher generation of the same master key": {
			true, hash, oneTransition,
			native([]SignedStatement{first}, new(fix.statement(keys[1], hash, 5, fix.owner, fix.second))),
		},
		"chain extended by a transition": {
			true, hash, oneTransition,
			native([]SignedStatement{first, second}, nil),
		},
		"S10: lower generation": {
			false, hash, oneTransition,
			native([]SignedStatement{first}, new(fix.statement(keys[1], hash, 3, fix.owner, fix.intruder))),
		},
		"S10: statement dropped, the transition is in force again": {
			false, hash, oneTransition,
			native([]SignedStatement{first}, nil),
		},
		"equal generation with another digest": {
			false, hash, oneTransition,
			native([]SignedStatement{first}, new(fix.statement(keys[1], hash, 4, fix.owner, fix.intruder))),
		},
		"S10: shorter chain": {
			false, hash, oneTransition,
			native(nil, new(fix.statement(keys[0], hash, 9, fix.intruder))),
		},
		"chain that diverges at the pinned position": {
			false, hash, oneTransition,
			native([]SignedStatement{divergent}, new(fix.statement(keys[3], hash, 9, fix.intruder))),
		},
		"longer chain that diverges at the pinned position": {
			false, hash, oneTransition,
			native([]SignedStatement{divergent, fix.transition(keys[3], keys[4], hash, 9, fix.intruder)}, nil),
		},
		"extended chain with a generation below the pinned one": {
			false, hash, oneTransition,
			native([]SignedStatement{first, fix.transition(keys[1], keys[2], hash, 3, fix.intruder)}, nil),
		},
		"S17: another anchor without a recovery": {
			false, legacy,
			[]Record{{Anchor: fix.anchor()}},
			[]Record{{Anchor: PublicKey(fix.attacker), Current: new(fix.statement(fix.attacker, legacy, 9, fix.intruder))}},
		},
		"same anchor after its certification": {
			true, legacy,
			[]Record{{Anchor: fix.anchor()}},
			[]Record{{Anchor: fix.anchor(), Certification: fix.certification(fix.platform, legacy, fix.anchor())}},
		},
		"recovery after a pin without one": {true, hash, oneTransition, recovered(1)},
		"recovery with a higher counter":   {true, hash, recovered(1), recovered(2)},
		"S13: recovery with a lower counter": {
			false, hash, recovered(2), recovered(1),
		},
		"S13: state without the pinned recovery": {
			false, hash, recovered(1), oneTransition,
		},
		"same counter with another master key": {
			false, hash, recovered(1),
			[]Record{{
				Anchor:   PublicKey(keys[3]),
				Recovery: fix.recovery(fix.platform, hash, 1, keys[3], fix.intruder),
			}},
		},
		"forked identity": {
			false, hash, oneTransition,
			[]Record{{Anchor: fix.anchor(), Chain: []SignedStatement{first}, Evidence: []SignedStatement{first, divergent}}},
		},
		"unknown identity": {false, hash, oneTransition, nil},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			pinned := Merge(cas.hash, cas.pinned, fix.platformKeys())
			pin, err := PinOf(pinned)
			require.NoError(t, err)

			offered := Merge(cas.hash, cas.offered, fix.platformKeys())
			assert.Equal(t, cas.expected, Extends(pin, offered))
		})
	}
}

func TestPinOf(t *testing.T) {
	t.Parallel()

	fix := newFixture(t)
	first := fix.transition(fix.keys[0], fix.keys[1], fix.hash, 2, fix.owner)
	current := fix.statement(fix.keys[1], fix.hash, 4, fix.owner)
	firstDigest, err := first.Digest()
	require.NoError(t, err)
	currentDigest, err := current.Digest()
	require.NoError(t, err)

	t.Run("state with a chain and a statement", func(t *testing.T) {
		t.Parallel()

		pin, err := PinOf(Merge(fix.hash, []Record{{Anchor: fix.anchor(), Chain: []SignedStatement{first}, Current: &current}}, nil))
		require.NoError(t, err)
		assert.Equal(t, Pin{
			Anchor:         fix.anchor(),
			ChainLength:    1,
			LastTransition: firstDigest,
			Generation:     4,
			Statement:      currentDigest,
		}, pin)
	})

	t.Run("the last transition is the statement in force", func(t *testing.T) {
		t.Parallel()

		pin, err := PinOf(Merge(fix.hash, []Record{{Anchor: fix.anchor(), Chain: []SignedStatement{first}}}, nil))
		require.NoError(t, err)
		assert.Equal(t, firstDigest, pin.Statement)
		assert.Equal(t, int64(2), pin.Generation)
	})

	t.Run("state without a statement", func(t *testing.T) {
		t.Parallel()

		pin, err := PinOf(Merge(fix.hash, []Record{{Anchor: fix.anchor()}}, nil))
		require.NoError(t, err)
		assert.Equal(t, Pin{Anchor: fix.anchor()}, pin)
	})

	t.Run("recovery counter", func(t *testing.T) {
		t.Parallel()

		pin, err := PinOf(Merge(fix.hash, []Record{{
			Anchor:   PublicKey(fix.keys[4]),
			Recovery: fix.recovery(fix.platform, fix.hash, 3, fix.keys[4], fix.owner),
		}}, fix.platformKeys()))
		require.NoError(t, err)
		assert.Equal(t, int64(3), pin.RecoveryCounter)
		assert.Equal(t, PublicKey(fix.keys[4]), pin.Anchor)
	})

	t.Run("invalid state", func(t *testing.T) {
		t.Parallel()

		_, err := PinOf(State{IdentityHash: fix.hash})
		require.Error(t, err)
	})
}
