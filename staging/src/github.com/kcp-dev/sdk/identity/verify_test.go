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
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixture holds the keys and locations the verification tests share.
type fixture struct {
	t testing.TB

	// hash is a native identity anchored in keys[0].
	hash string
	// legacyHash is a legacy identity whose first master key is keys[0] too.
	legacyHash string

	keys     []ed25519.PrivateKey
	attacker ed25519.PrivateKey
	platform ed25519.PrivateKey
	// retired is a platform key that is no longer in the file.
	retired ed25519.PrivateKey

	owner, second, third HolderReference
	intruder             HolderReference
}

func newFixture(tb testing.TB) fixture {
	tb.Helper()

	fix := fixture{
		t:          tb,
		legacyHash: "0000000000000000000000000000000000000000000000000000000000000000",
		owner:      testHolder("cluster-a", "export"),
		second:     testHolder("cluster-b", "export"),
		third:      testHolder("cluster-c", "export"),
		intruder:   testHolder("cluster-x", "export"),
	}
	for seed := byte(1); seed <= 5; seed++ {
		_, key := testKey(tb, seed)
		fix.keys = append(fix.keys, key)
	}
	_, fix.attacker = testKey(tb, 9)
	_, fix.platform = testKey(tb, 20)
	_, fix.retired = testKey(tb, 21)
	fix.hash = NativeHash(PublicKey(fix.keys[0]))
	return fix
}

func (fix fixture) platformKeys() []ed25519.PublicKey {
	return []ed25519.PublicKey{PublicKey(fix.platform)}
}

func (fix fixture) anchor() ed25519.PublicKey {
	return PublicKey(fix.keys[0])
}

// statement returns a statement for hash signed by key.
func (fix fixture) statement(key ed25519.PrivateKey, hash string, generation int64, members ...HolderReference) SignedStatement {
	fix.t.Helper()

	signed, err := SignStatement(key, Statement{
		Version:      FormatVersion,
		Algorithm:    Algorithm,
		IdentityHash: hash,
		Generation:   generation,
		MasterKey:    PublicKey(key),
		Members:      members,
	})
	require.NoError(fix.t, err)
	return signed
}

// transition returns a transition for hash from key to next, with the proof of next.
func (fix fixture) transition(key, next ed25519.PrivateKey, hash string, generation int64, members ...HolderReference) SignedStatement {
	fix.t.Helper()

	proof, err := SignNextMaster(next, hash, generation)
	require.NoError(fix.t, err)
	signed, err := SignStatement(key, Statement{
		Version:         FormatVersion,
		Algorithm:       Algorithm,
		IdentityHash:    hash,
		Generation:      generation,
		MasterKey:       PublicKey(key),
		Members:         members,
		NextMasterKey:   PublicKey(next),
		NextMasterProof: proof,
	})
	require.NoError(fix.t, err)
	return signed
}

// resign changes a statement and signs it again with key.
func (fix fixture) resign(key ed25519.PrivateKey, statement SignedStatement, change func(*Statement)) SignedStatement {
	fix.t.Helper()

	change(&statement.Statement)
	signed, err := SignStatement(key, statement.Statement)
	require.NoError(fix.t, err)
	return signed
}

func (fix fixture) certification(key ed25519.PrivateKey, hash string, anchor ed25519.PublicKey) *Certification {
	fix.t.Helper()

	certification, err := SignCertification(key, hash, anchor)
	require.NoError(fix.t, err)
	return &certification
}

func (fix fixture) recovery(key ed25519.PrivateKey, hash string, counter int64, master ed25519.PrivateKey, members ...HolderReference) *Recovery {
	fix.t.Helper()

	recovery, err := SignRecovery(key, hash, counter, PublicKey(master), members)
	require.NoError(fix.t, err)
	return &recovery
}

// chain returns count transitions of the native identity, with generations from 1,
// and the master keys: keys[i] signs the transition at position i.
func (fix fixture) chain(count int, members ...HolderReference) ([]SignedStatement, []ed25519.PrivateKey) {
	fix.t.Helper()

	keys := make([]ed25519.PrivateKey, 0, count+1)
	keys = append(keys, fix.keys[0])
	chain := make([]SignedStatement, 0, count)
	for i := range count {
		_, next := testKey(fix.t, byte(100+i))
		chain = append(chain, fix.transition(keys[i], next, fix.hash, int64(i+1), members...))
		keys = append(keys, next)
	}
	return chain, keys
}

func TestVerify(t *testing.T) {
	t.Parallel()

	fix := newFixture(t)
	hash := fix.hash
	keys := fix.keys

	first := fix.transition(keys[0], keys[1], hash, 2, fix.owner)
	second := fix.transition(keys[1], keys[2], hash, 5, fix.owner, fix.second)

	type expectation struct {
		status     AnchorStatus
		master     ed25519.PrivateKey
		generation int64
		members    []HolderReference
	}

	cases := map[string]struct {
		hash    string
		record  Record
		want    expectation
		wantErr string
	}{
		"native identity without a statement": {
			hash:   hash,
			record: Record{Anchor: fix.anchor()},
			want:   expectation{AnchorNative, keys[0], 0, nil},
		},
		"native identity with a statement": {
			hash: hash,
			record: Record{
				Anchor:  fix.anchor(),
				Current: new(fix.statement(keys[0], hash, 1, fix.owner, fix.second)),
			},
			want: expectation{AnchorNative, keys[0], 1, []HolderReference{fix.owner, fix.second}},
		},
		"the last transition names the members until the next key signs": {
			hash: hash,
			record: Record{
				Anchor: fix.anchor(),
				Chain:  []SignedStatement{first, second},
			},
			want: expectation{AnchorNative, keys[2], 5, []HolderReference{fix.owner, fix.second}},
		},
		"statement of the key at the end of the chain": {
			hash: hash,
			record: Record{
				Anchor:  fix.anchor(),
				Chain:   []SignedStatement{first, second},
				Current: new(fix.statement(keys[2], hash, 6, fix.third)),
			},
			want: expectation{AnchorNative, keys[2], 6, []HolderReference{fix.third}},
		},
		"legacy identity without a certification": {
			hash:   fix.legacyHash,
			record: Record{Anchor: fix.anchor()},
			want:   expectation{AnchorUnverified, keys[0], 0, nil},
		},
		"legacy identity with a certification": {
			hash: fix.legacyHash,
			record: Record{
				Anchor:        fix.anchor(),
				Certification: fix.certification(fix.platform, fix.legacyHash, fix.anchor()),
			},
			want: expectation{AnchorCertified, keys[0], 0, nil},
		},
		"recovery replaces the anchor and names the members": {
			hash: hash,
			record: Record{
				Anchor:   PublicKey(keys[3]),
				Recovery: fix.recovery(fix.platform, hash, 1, keys[3], fix.owner),
			},
			want: expectation{AnchorRecovered, keys[3], 0, []HolderReference{fix.owner}},
		},
		"statement below a recovery": {
			hash: hash,
			record: Record{
				Anchor:   PublicKey(keys[3]),
				Recovery: fix.recovery(fix.platform, hash, 1, keys[3], fix.owner),
				Current:  new(fix.statement(keys[3], hash, 1, fix.second)),
			},
			want: expectation{AnchorRecovered, keys[3], 1, []HolderReference{fix.second}},
		},

		"empty identity hash": {
			hash:    "",
			record:  Record{Anchor: fix.anchor()},
			wantErr: "identity hash is empty",
		},
		"anchor of the wrong size": {
			hash:    hash,
			record:  Record{Anchor: fix.anchor()[:8]},
			wantErr: "anchor has 8 bytes",
		},
		"S3: statement for a foreign hash signed with an own key": {
			hash: hash,
			record: Record{
				Anchor:  fix.anchor(),
				Current: new(fix.statement(fix.attacker, hash, 1, fix.intruder)),
			},
			wantErr: "not signed by the current master key",
		},
		"S5: superseded master key signs a statement with a high generation": {
			hash: hash,
			record: Record{
				Anchor:  fix.anchor(),
				Chain:   []SignedStatement{first},
				Current: new(fix.statement(keys[0], hash, 1000, fix.intruder)),
			},
			wantErr: "not signed by the current master key",
		},
		"S6: superseded master key signs a statement below the transition": {
			hash: hash,
			record: Record{
				Anchor:  fix.anchor(),
				Chain:   []SignedStatement{first},
				Current: new(fix.statement(keys[0], hash, 1, fix.intruder)),
			},
			wantErr: "not signed by the current master key",
		},
		"S7: statement of another identity with the same master key": {
			hash: hash,
			record: Record{
				Anchor:  fix.anchor(),
				Current: new(fix.statement(keys[0], fix.legacyHash, 1, fix.intruder)),
			},
			wantErr: "statement is for identity",
		},
		"S8: transition signed by the next master key instead of the current one": {
			hash: hash,
			record: Record{
				Anchor: fix.anchor(),
				Chain: []SignedStatement{
					fix.resign(fix.attacker, fix.transition(keys[0], fix.attacker, hash, 1, fix.intruder), func(*Statement) {}),
				},
			},
			wantErr: "signature of the master key does not verify",
		},
		"S9: transition without the proof of the next master key": {
			hash: hash,
			record: Record{
				Anchor: fix.anchor(),
				Chain: []SignedStatement{
					fix.resign(keys[0], first, func(statement *Statement) { statement.NextMasterProof = nil }),
				},
			},
			wantErr: "proof of the next master key does not verify",
		},
		"S9: proof of the next master key for another generation": {
			hash: hash,
			record: Record{
				Anchor: fix.anchor(),
				Chain: []SignedStatement{
					fix.resign(keys[0], first, func(statement *Statement) { statement.Generation = 3 }),
				},
			},
			wantErr: "proof of the next master key does not verify",
		},
		"S9: transition to a key whose proof was made by another key": {
			hash: hash,
			record: Record{
				Anchor: fix.anchor(),
				Chain: []SignedStatement{
					fix.resign(keys[0], first, func(statement *Statement) { statement.NextMasterKey = PublicKey(keys[4]) }),
				},
			},
			wantErr: "proof of the next master key does not verify",
		},
		"unknown version": {
			hash: hash,
			record: Record{
				Anchor: fix.anchor(),
				Current: new(fix.resign(keys[0], fix.statement(keys[0], hash, 1), func(statement *Statement) {
					statement.Version = FormatVersion + 1
				})),
			},
			wantErr: "unknown version 2",
		},
		"unknown algorithm": {
			hash: hash,
			record: Record{
				Anchor: fix.anchor(),
				Current: new(fix.resign(keys[0], fix.statement(keys[0], hash, 1), func(statement *Statement) {
					statement.Algorithm = "none"
				})),
			},
			wantErr: `unknown algorithm "none"`,
		},
		"statement changed after signing": {
			hash: hash,
			record: Record{
				Anchor: fix.anchor(),
				Current: func() *SignedStatement {
					statement := fix.statement(keys[0], hash, 1, fix.owner)
					statement.Members = []HolderReference{fix.intruder}
					return &statement
				}(),
			},
			wantErr: "signature of the master key does not verify",
		},
		"more members than allowed": {
			hash: hash,
			record: Record{
				Anchor:  fix.anchor(),
				Current: new(fix.statement(keys[0], hash, 1, manyHolders(MaxMembers+1)...)),
			},
			wantErr: "33 members, at most 32 are allowed",
		},
		"member named twice": {
			hash: hash,
			record: Record{
				Anchor:  fix.anchor(),
				Current: new(fix.statement(keys[0], hash, 1, fix.owner, fix.owner)),
			},
			wantErr: "member 1 is named twice",
		},
		"member without a cluster": {
			hash: hash,
			record: Record{
				Anchor:  fix.anchor(),
				Current: new(fix.statement(keys[0], hash, 1, HolderReference{Resource: "apiexports", Name: "export"})),
			},
			wantErr: "resource, cluster and name are required",
		},
		"member with an oversized field": {
			hash: hash,
			record: Record{
				Anchor:  fix.anchor(),
				Current: new(fix.statement(keys[0], hash, 1, testHolder("cluster-a", strings.Repeat("n", MaxReferenceFieldLength+1)))),
			},
			wantErr: "a field is longer than 253",
		},
		"generation zero": {
			hash: hash,
			record: Record{
				Anchor:  fix.anchor(),
				Current: new(fix.statement(keys[0], hash, 0, fix.owner)),
			},
			wantErr: "generation 0 is below 1",
		},
		"R7: the highest generation is accepted": {
			hash: hash,
			record: Record{
				Anchor:  fix.anchor(),
				Current: new(fix.statement(keys[0], hash, MaxGeneration, fix.owner)),
			},
			want: expectation{AnchorNative, keys[0], MaxGeneration, []HolderReference{fix.owner}},
		},
		"generation that a patch of the holder would not keep": {
			hash: hash,
			record: Record{
				Anchor:  fix.anchor(),
				Current: new(fix.statement(keys[0], hash, MaxGeneration+1, fix.owner)),
			},
			wantErr: "is above 9007199254740991",
		},
		"statement with a generation that is not above the last transition": {
			hash: hash,
			record: Record{
				Anchor:  fix.anchor(),
				Chain:   []SignedStatement{first},
				Current: new(fix.statement(keys[1], hash, 2, fix.owner)),
			},
			wantErr: "not signed by the current master key or superseded",
		},
		"transition as current statement": {
			hash: hash,
			record: Record{
				Anchor:  fix.anchor(),
				Current: &first,
			},
			wantErr: "a transition belongs to the chain",
		},
		"statement without a next master key in the chain": {
			hash: hash,
			record: Record{
				Anchor: fix.anchor(),
				Chain:  []SignedStatement{fix.statement(keys[0], hash, 1, fix.owner)},
			},
			wantErr: "statement names no next master key",
		},
		"chain whose generations do not rise": {
			hash: hash,
			record: Record{
				Anchor: fix.anchor(),
				Chain: []SignedStatement{
					first,
					fix.transition(keys[1], keys[2], hash, 2, fix.owner),
				},
			},
			wantErr: "chain has 2 transitions, 1 of them follow from the anchor",
		},
		"chain in the wrong order": {
			hash: hash,
			record: Record{
				Anchor: fix.anchor(),
				Chain:  []SignedStatement{second, first},
			},
			wantErr: "chain position 0: transition is not signed by the master key in force",
		},
		"transition back to a key that was master before": {
			hash: hash,
			record: Record{
				Anchor: fix.anchor(),
				Chain: []SignedStatement{
					first,
					fix.transition(keys[1], keys[0], hash, 3, fix.owner),
				},
			},
			wantErr: "chain has 2 transitions, 1 of them follow from the anchor",
		},
		"transition to the same key": {
			hash: hash,
			record: Record{
				Anchor: fix.anchor(),
				Chain:  []SignedStatement{fix.transition(keys[0], keys[0], hash, 1, fix.owner)},
			},
			wantErr: "next master key is the master key",
		},
		"chain longer than allowed": {
			hash: hash,
			record: Record{
				Anchor: fix.anchor(),
				Chain:  make([]SignedStatement, MaxChainLength+1),
			},
			wantErr: "chain has 17 transitions, at most 16 are allowed",
		},
		"more evidence than allowed": {
			hash: hash,
			record: Record{
				Anchor:   fix.anchor(),
				Evidence: make([]SignedStatement, MaxEvidence+1),
			},
			wantErr: "evidence has 3 statements, at most 2 are allowed",
		},
		"evidence that proves nothing": {
			hash: hash,
			record: Record{
				Anchor:   fix.anchor(),
				Evidence: []SignedStatement{fix.statement(keys[0], hash, 1, fix.owner)},
			},
			wantErr: "statement proves no fork and no conflict",
		},
		"certification names another anchor": {
			hash: fix.legacyHash,
			record: Record{
				Anchor:        fix.anchor(),
				Certification: fix.certification(fix.platform, fix.legacyHash, PublicKey(fix.attacker)),
			},
			wantErr: "certification names another anchor",
		},
		"certification for another identity": {
			hash: fix.legacyHash,
			record: Record{
				Anchor:        fix.anchor(),
				Certification: fix.certification(fix.platform, hash, fix.anchor()),
			},
			wantErr: "certification is for identity",
		},
		"S12: certification signed with a key that is not a platform key": {
			hash: fix.legacyHash,
			record: Record{
				Anchor:        PublicKey(fix.attacker),
				Certification: fix.certification(fix.attacker, fix.legacyHash, PublicKey(fix.attacker)),
			},
			wantErr: "certification: not signed by a platform key",
		},
		"S12: recovery signed with a key that is not a platform key": {
			hash: hash,
			record: Record{
				Anchor:   PublicKey(fix.attacker),
				Recovery: fix.recovery(fix.attacker, hash, 1, fix.attacker, fix.intruder),
			},
			wantErr: "recovery: not signed by a platform key",
		},
		"S14: recovery signed with a platform key that was removed": {
			hash: hash,
			record: Record{
				Anchor:   PublicKey(fix.attacker),
				Recovery: fix.recovery(fix.retired, hash, 7, fix.attacker, fix.intruder),
			},
			wantErr: "recovery: not signed by a platform key",
		},
		"recovery for another identity": {
			hash: hash,
			record: Record{
				Anchor:   PublicKey(keys[3]),
				Recovery: fix.recovery(fix.platform, fix.legacyHash, 1, keys[3]),
			},
			wantErr: "recovery is for identity",
		},
		"recovery with counter zero": {
			hash: hash,
			record: Record{
				Anchor:   PublicKey(keys[3]),
				Recovery: fix.recovery(fix.platform, hash, 0, keys[3]),
			},
			wantErr: "counter 0 is below 1",
		},
		"recovery with a counter that a patch of the holder would not keep": {
			hash: hash,
			record: Record{
				Anchor:   PublicKey(keys[3]),
				Recovery: fix.recovery(fix.platform, hash, MaxGeneration+1, keys[3]),
			},
			wantErr: "is above 9007199254740991",
		},
		"anchor next to a recovery is not its master key": {
			hash: hash,
			record: Record{
				Anchor:   fix.anchor(),
				Recovery: fix.recovery(fix.platform, hash, 1, keys[3]),
			},
			wantErr: "anchor is not the master key of the recovery",
		},
		"statement of the old master key below a recovery": {
			hash: hash,
			record: Record{
				Anchor:   PublicKey(keys[3]),
				Recovery: fix.recovery(fix.platform, hash, 1, keys[3], fix.owner),
				Current:  new(fix.statement(keys[0], hash, 9, fix.intruder)),
			},
			wantErr: "not signed by the current master key",
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			state, err := Verify(cas.hash, cas.record, fix.platformKeys())
			if cas.wantErr != "" {
				require.ErrorContains(t, err, cas.wantErr)
				assert.Empty(t, state, "nothing of a record that does not verify may be used")
				return
			}
			require.NoError(t, err)

			assert.True(t, state.Valid())
			assert.Equal(t, cas.want.status, state.AnchorStatus)
			assert.Equal(t, PublicKey(cas.want.master), state.MasterKey)
			assert.Equal(t, cas.want.generation, state.Generation)
			assert.Equal(t, cas.want.members, state.Members)
		})
	}
}

func manyHolders(count int) []HolderReference {
	holders := make([]HolderReference, 0, count)
	for i := range count {
		holders = append(holders, testHolder(fmt.Sprintf("cluster-%d", i), "export"))
	}
	return holders
}

func TestVerify_reportsProvenFork(t *testing.T) {
	t.Parallel()

	fix := newFixture(t)
	left := fix.transition(fix.keys[0], fix.keys[1], fix.hash, 1, fix.owner)
	right := fix.transition(fix.keys[0], fix.keys[2], fix.hash, 1, fix.owner)

	state, err := Verify(fix.hash, Record{
		Anchor:   fix.anchor(),
		Evidence: []SignedStatement{left, right},
	}, fix.platformKeys())

	require.NoError(t, err, "a fork proven by signatures is a result, not a broken record")
	assert.False(t, state.Valid())
	assert.Equal(t, ReasonFork, state.Invalid)
	assert.Len(t, state.Evidence, 2)
}

func TestMerge(t *testing.T) {
	t.Parallel()

	fix := newFixture(t)
	hash := fix.hash
	legacy := fix.legacyHash
	keys := fix.keys

	first := fix.transition(keys[0], keys[1], hash, 2, fix.owner)
	second := fix.transition(keys[1], keys[2], hash, 5, fix.owner, fix.second)
	fork := fix.transition(keys[0], keys[3], hash, 2, fix.owner)
	statement := fix.statement(keys[0], hash, 1, fix.owner)

	attackerChain := Record{
		Anchor:  PublicKey(fix.attacker),
		Chain:   []SignedStatement{fix.transition(fix.attacker, keys[4], hash, 1, fix.intruder)},
		Current: new(fix.statement(keys[4], hash, 2, fix.intruder)),
	}
	legacyAttacker := Record{
		Anchor:  PublicKey(fix.attacker),
		Current: new(fix.statement(fix.attacker, legacy, 1, fix.intruder)),
	}
	certified := Record{
		Anchor:        fix.anchor(),
		Certification: fix.certification(fix.platform, legacy, fix.anchor()),
	}

	type expectation struct {
		known      bool
		invalid    InvalidReason
		status     AnchorStatus
		master     ed25519.PrivateKey
		generation int64
		members    []HolderReference
		chain      int
		evidence   int
	}

	cases := map[string]struct {
		hash    string
		records []Record
		want    expectation
	}{
		"no record": {
			hash: hash,
			want: expectation{},
		},
		"only records without an anchor": {
			hash:    hash,
			records: []Record{{Current: &statement}},
			want:    expectation{},
		},
		"holders with chains of different length agree on the longest": {
			hash: hash,
			records: []Record{
				{Anchor: fix.anchor(), Chain: []SignedStatement{first}},
				{Anchor: fix.anchor(), Chain: []SignedStatement{first, second}},
				{Anchor: fix.anchor()},
			},
			want: expectation{true, "", AnchorNative, keys[2], 5, []HolderReference{fix.owner, fix.second}, 2, 0},
		},
		"the highest generation of the current master key wins": {
			hash: hash,
			records: []Record{
				{Anchor: fix.anchor(), Current: &statement},
				{Anchor: fix.anchor(), Current: new(fix.statement(keys[0], hash, 3, fix.second))},
				{Anchor: fix.anchor(), Current: new(fix.statement(keys[0], hash, 2, fix.third))},
			},
			want: expectation{true, "", AnchorNative, keys[0], 3, []HolderReference{fix.second}, 0, 0},
		},
		"S3: statement for a foreign hash signed with an own key is dropped": {
			hash: hash,
			records: []Record{
				{Anchor: fix.anchor(), Current: &statement},
				{Anchor: fix.anchor(), Current: new(fix.statement(fix.attacker, hash, 9, fix.intruder))},
			},
			want: expectation{true, "", AnchorNative, keys[0], 1, []HolderReference{fix.owner}, 0, 0},
		},
		"S4: chain with another anchor for a native hash is dropped": {
			hash: hash,
			records: []Record{
				attackerChain,
				{Anchor: fix.anchor(), Current: &statement},
			},
			want: expectation{true, "", AnchorNative, keys[0], 1, []HolderReference{fix.owner}, 0, 0},
		},
		"S5: statement of a superseded master key with a high generation is dropped": {
			hash: hash,
			records: []Record{
				{Anchor: fix.anchor(), Chain: []SignedStatement{first}},
				{Anchor: fix.anchor(), Current: new(fix.statement(keys[0], hash, 1000, fix.intruder))},
			},
			want: expectation{true, "", AnchorNative, keys[1], 2, []HolderReference{fix.owner}, 1, 0},
		},
		"S6: statement of a superseded master key below the transition is dropped": {
			hash: hash,
			records: []Record{
				{Anchor: fix.anchor(), Chain: []SignedStatement{first}},
				{Anchor: fix.anchor(), Current: &statement},
			},
			want: expectation{true, "", AnchorNative, keys[1], 2, []HolderReference{fix.owner}, 1, 0},
		},
		"S7: statement of another identity is dropped": {
			hash: hash,
			records: []Record{
				{Anchor: fix.anchor(), Current: &statement},
				{Anchor: fix.anchor(), Current: new(fix.statement(keys[0], legacy, 9, fix.intruder))},
			},
			want: expectation{true, "", AnchorNative, keys[0], 1, []HolderReference{fix.owner}, 0, 0},
		},
		"S8: transition signed by the next master key only is dropped": {
			hash: hash,
			records: []Record{
				{Anchor: fix.anchor(), Current: &statement},
				{Anchor: fix.anchor(), Chain: []SignedStatement{
					fix.resign(fix.attacker, fix.transition(keys[0], fix.attacker, hash, 2, fix.intruder), func(*Statement) {}),
				}},
			},
			want: expectation{true, "", AnchorNative, keys[0], 1, []HolderReference{fix.owner}, 0, 0},
		},
		"S9: transition without the proof of the next master key is dropped": {
			hash: hash,
			records: []Record{
				{Anchor: fix.anchor(), Current: &statement},
				{Anchor: fix.anchor(), Chain: []SignedStatement{
					fix.resign(keys[0], first, func(statement *Statement) { statement.NextMasterProof = nil }),
				}},
			},
			want: expectation{true, "", AnchorNative, keys[0], 1, []HolderReference{fix.owner}, 0, 0},
		},
		"two transitions of one master key are a fork": {
			hash: hash,
			records: []Record{
				{Anchor: fix.anchor(), Chain: []SignedStatement{first, second}},
				{Anchor: fix.anchor(), Chain: []SignedStatement{fork}},
			},
			want: expectation{true, ReasonFork, AnchorNative, keys[0], 0, nil, 0, 2},
		},
		"a fork is kept by its evidence alone": {
			hash: hash,
			records: []Record{
				{Anchor: fix.anchor(), Evidence: []SignedStatement{first, fork}},
			},
			want: expectation{true, ReasonFork, AnchorNative, keys[0], 0, nil, 0, 2},
		},
		"a fork below the first transition keeps the chain up to it": {
			hash: hash,
			records: []Record{
				{Anchor: fix.anchor(), Chain: []SignedStatement{first, second}},
				{Anchor: fix.anchor(), Evidence: []SignedStatement{fix.transition(keys[1], keys[4], hash, 6, fix.intruder)}},
			},
			want: expectation{true, ReasonFork, AnchorNative, keys[1], 2, nil, 1, 2},
		},
		"a recovery repairs a fork": {
			hash: hash,
			records: []Record{
				{Anchor: fix.anchor(), Chain: []SignedStatement{first, second}},
				{Anchor: fix.anchor(), Chain: []SignedStatement{fork}},
				{Anchor: PublicKey(keys[4]), Recovery: fix.recovery(fix.platform, hash, 1, keys[4], fix.owner)},
			},
			want: expectation{true, "", AnchorRecovered, keys[4], 0, []HolderReference{fix.owner}, 0, 0},
		},
		"two statements with one generation are a conflict": {
			hash: hash,
			records: []Record{
				{Anchor: fix.anchor(), Current: new(fix.statement(keys[0], hash, 4, fix.owner))},
				{Anchor: fix.anchor(), Current: new(fix.statement(keys[0], hash, 4, fix.owner, fix.second))},
			},
			want: expectation{true, ReasonStatementConflict, AnchorNative, keys[0], 4, nil, 0, 2},
		},
		"a higher generation repairs a conflict": {
			hash: hash,
			records: []Record{
				{Anchor: fix.anchor(), Evidence: []SignedStatement{
					fix.statement(keys[0], hash, 4, fix.owner),
					fix.statement(keys[0], hash, 4, fix.owner, fix.second),
				}},
				{Anchor: fix.anchor(), Current: new(fix.statement(keys[0], hash, 5, fix.owner))},
			},
			want: expectation{true, "", AnchorNative, keys[0], 5, []HolderReference{fix.owner}, 0, 0},
		},
		"a conflict below the highest generation does not matter": {
			hash: hash,
			records: []Record{
				{Anchor: fix.anchor(), Current: new(fix.statement(keys[0], hash, 3, fix.owner))},
				{Anchor: fix.anchor(), Current: new(fix.statement(keys[0], hash, 3, fix.second))},
				{Anchor: fix.anchor(), Current: new(fix.statement(keys[0], hash, 4, fix.third))},
			},
			want: expectation{true, "", AnchorNative, keys[0], 4, []HolderReference{fix.third}, 0, 0},
		},
		"legacy holders that agree on the anchor": {
			hash: legacy,
			records: []Record{
				{Anchor: fix.anchor()},
				{Anchor: fix.anchor(), Current: new(fix.statement(keys[0], legacy, 1, fix.owner))},
			},
			want: expectation{true, "", AnchorUnverified, keys[0], 1, []HolderReference{fix.owner}, 0, 0},
		},
		"R8: legacy holders with different anchors invalidate the identity": {
			hash:    legacy,
			records: []Record{{Anchor: fix.anchor()}, legacyAttacker},
			want:    expectation{true, ReasonAnchorConflict, "", nil, 0, nil, 0, 0},
		},
		"S15: a replaced anchor loses against the certification": {
			hash:    legacy,
			records: []Record{legacyAttacker, certified},
			want:    expectation{true, "", AnchorCertified, keys[0], 0, nil, 0, 0},
		},
		"S15: the certified anchor holds when every holder was replaced but one kept the certification": {
			hash: legacy,
			records: []Record{
				legacyAttacker,
				{Anchor: PublicKey(fix.attacker), Certification: certified.Certification},
			},
			want: expectation{true, "", AnchorCertified, keys[0], 0, nil, 0, 0},
		},
		"S12: a certification of an own key is ignored": {
			hash: legacy,
			records: []Record{
				{Anchor: fix.anchor()},
				{Anchor: fix.anchor(), Certification: fix.certification(fix.attacker, legacy, PublicKey(fix.attacker))},
			},
			want: expectation{true, "", AnchorUnverified, keys[0], 0, nil, 0, 0},
		},
		"two certifications for one hash invalidate the identity": {
			hash: legacy,
			records: []Record{
				certified,
				{Anchor: PublicKey(keys[1]), Certification: fix.certification(fix.platform, legacy, PublicKey(keys[1]))},
			},
			want: expectation{true, ReasonCertificationConflict, "", nil, 0, nil, 0, 0},
		},
		"a recovery repairs two certifications": {
			hash: legacy,
			records: []Record{
				certified,
				{Anchor: PublicKey(keys[1]), Certification: fix.certification(fix.platform, legacy, PublicKey(keys[1]))},
				{Anchor: PublicKey(keys[4]), Recovery: fix.recovery(fix.platform, legacy, 1, keys[4], fix.owner)},
			},
			want: expectation{true, "", AnchorRecovered, keys[4], 0, []HolderReference{fix.owner}, 0, 0},
		},
		"S12: a recovery signed with an own key is ignored": {
			hash: hash,
			records: []Record{
				{Anchor: fix.anchor(), Current: &statement},
				{Anchor: PublicKey(fix.attacker), Recovery: fix.recovery(fix.attacker, hash, 9, fix.attacker, fix.intruder)},
			},
			want: expectation{true, "", AnchorNative, keys[0], 1, []HolderReference{fix.owner}, 0, 0},
		},
		"S13: an older recovery loses against a newer one": {
			hash: hash,
			records: []Record{
				{Anchor: PublicKey(keys[3]), Recovery: fix.recovery(fix.platform, hash, 1, keys[3], fix.intruder)},
				{Anchor: PublicKey(keys[4]), Recovery: fix.recovery(fix.platform, hash, 2, keys[4], fix.owner)},
			},
			want: expectation{true, "", AnchorRecovered, keys[4], 0, []HolderReference{fix.owner}, 0, 0},
		},
		"S14: a recovery of a removed platform key is ignored": {
			hash: hash,
			records: []Record{
				{Anchor: fix.anchor(), Current: &statement},
				{Anchor: PublicKey(fix.attacker), Recovery: fix.recovery(fix.retired, hash, 9, fix.attacker, fix.intruder)},
			},
			want: expectation{true, "", AnchorNative, keys[0], 1, []HolderReference{fix.owner}, 0, 0},
		},
		"two recoveries with the highest counter invalidate the identity": {
			hash: hash,
			records: []Record{
				{Anchor: PublicKey(keys[3]), Recovery: fix.recovery(fix.platform, hash, 2, keys[3], fix.owner)},
				{Anchor: PublicKey(keys[4]), Recovery: fix.recovery(fix.platform, hash, 2, keys[4], fix.owner)},
			},
			want: expectation{true, ReasonRecoveryConflict, "", nil, 0, nil, 0, 0},
		},
		"a higher counter repairs two recoveries": {
			hash: hash,
			records: []Record{
				{Anchor: PublicKey(keys[3]), Recovery: fix.recovery(fix.platform, hash, 2, keys[3], fix.owner)},
				{Anchor: PublicKey(keys[4]), Recovery: fix.recovery(fix.platform, hash, 2, keys[4], fix.owner)},
				{Anchor: PublicKey(keys[2]), Recovery: fix.recovery(fix.platform, hash, 3, keys[2], fix.second)},
			},
			want: expectation{true, "", AnchorRecovered, keys[2], 0, []HolderReference{fix.second}, 0, 0},
		},
		"statements of the old chain do not count below a recovery": {
			hash: hash,
			records: []Record{
				{Anchor: fix.anchor(), Chain: []SignedStatement{first}, Current: new(fix.statement(keys[1], hash, 9, fix.intruder))},
				{Anchor: PublicKey(keys[4]), Recovery: fix.recovery(fix.platform, hash, 1, keys[4], fix.owner)},
			},
			want: expectation{true, "", AnchorRecovered, keys[4], 0, []HolderReference{fix.owner}, 0, 0},
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			state := Merge(cas.hash, cas.records, fix.platformKeys())

			var master ed25519.PublicKey
			if cas.want.master != nil {
				master = PublicKey(cas.want.master)
			}
			assert.Equal(t, cas.want.known, state.Known())
			assert.Equal(t, cas.want.invalid, state.Invalid)
			assert.Equal(t, cas.want.known && cas.want.invalid == "", state.Valid())
			assert.Equal(t, cas.want.status, state.AnchorStatus)
			assert.Equal(t, master, state.MasterKey)
			assert.Equal(t, cas.want.generation, state.Generation)
			assert.Equal(t, cas.want.members, state.Members)
			assert.Len(t, state.Chain, cas.want.chain)
			assert.Len(t, state.Evidence, cas.want.evidence)
			assert.False(t, state.Names(fix.intruder), "the attacker's location is never named")

			again, err := Verify(cas.hash, state.Record(), fix.platformKeys())
			if !state.Known() || len(state.Anchor) == 0 {
				return
			}
			require.NoError(t, err, "what Merge returns must verify as the record of one holder")
			assert.Equal(t, state, again, "storing a merged state and reading it back must not change it")
		})
	}
}

func TestMerge_chainStopsAtTheLimit(t *testing.T) {
	t.Parallel()

	fix := newFixture(t)

	chain, keys := fix.chain(MaxChainLength+1, fix.owner)

	state := Merge(fix.hash, []Record{{Anchor: fix.anchor(), Chain: chain}}, nil)

	assert.True(t, state.Valid())
	assert.Len(t, state.Chain, MaxChainLength)
	assert.Equal(t, PublicKey(keys[MaxChainLength]), state.MasterKey, "a transition beyond the limit must not take effect")
}

func TestState_IsMember(t *testing.T) {
	t.Parallel()

	fix := newFixture(t)
	hash := fix.hash
	keys := fix.keys

	proof := func(key ed25519.PrivateKey, hash string, holder HolderReference) *PossessionProof {
		proof, err := SignPossession(key, hash, holder)
		require.NoError(t, err)
		return &proof
	}

	plain := Merge(hash, []Record{{Anchor: fix.anchor()}}, nil)
	named := Merge(hash, []Record{{
		Anchor:  fix.anchor(),
		Current: new(fix.statement(keys[0], hash, 1, fix.second)),
	}}, nil)
	moved := Merge(hash, []Record{{
		Anchor: fix.anchor(),
		Chain:  []SignedStatement{fix.transition(keys[0], keys[1], hash, 1, fix.second)},
	}}, nil)
	forked := Merge(hash, []Record{{
		Anchor: fix.anchor(),
		Evidence: []SignedStatement{
			fix.transition(keys[0], keys[1], hash, 1, fix.owner),
			fix.transition(keys[0], keys[2], hash, 1, fix.owner),
		},
	}}, nil)
	require.Equal(t, ReasonFork, forked.Invalid)

	otherKind := fix.owner
	otherKind.Resource = "clustercachedresources"
	otherGroup := fix.owner
	otherGroup.Group = "cache.kcp.io"

	cases := map[string]struct {
		expected bool
		state    State
		holder   HolderReference
		proof    *PossessionProof
	}{
		"key holder with a proof":                               {true, plain, fix.owner, proof(keys[0], hash, fix.owner)},
		"S16: holder without a proof that is not named":         {false, plain, fix.intruder, nil},
		"S16: holder with an empty proof":                       {false, plain, fix.intruder, &PossessionProof{}},
		"S1: holder with a proof of its own key":                {false, plain, fix.intruder, proof(fix.attacker, hash, fix.intruder)},
		"S2: proof copied to another cluster":                   {false, plain, fix.intruder, proof(keys[0], hash, fix.owner)},
		"S2: proof copied to another name":                      {false, plain, testHolder("cluster-a", "other"), proof(keys[0], hash, fix.owner)},
		"S2: proof copied to another resource":                  {false, plain, otherKind, proof(keys[0], hash, fix.owner)},
		"S2: proof copied to another group":                     {false, plain, otherGroup, proof(keys[0], hash, fix.owner)},
		"proof for another identity":                            {false, plain, fix.owner, proof(keys[0], fix.legacyHash, fix.owner)},
		"named holder without a proof":                          {true, named, fix.second, nil},
		"holder that is not named, without a proof":             {false, named, fix.third, nil},
		"key holder next to named holders":                      {true, named, fix.owner, proof(keys[0], hash, fix.owner)},
		"holder with the old key after a transition":            {false, moved, fix.owner, proof(keys[0], hash, fix.owner)},
		"holder with the new key after a transition":            {true, moved, fix.third, proof(keys[1], hash, fix.third)},
		"holder named by the transition":                        {true, moved, fix.second, nil},
		"named holder of a forked identity":                     {false, forked, fix.owner, nil},
		"key holder of a forked identity":                       {false, forked, fix.owner, proof(keys[0], hash, fix.owner)},
		"holder of an identity nothing is known about":          {false, State{IdentityHash: hash}, fix.owner, proof(keys[0], hash, fix.owner)},
		"holder of a state without a master key but with names": {false, State{IdentityHash: hash, Members: []HolderReference{fix.owner}}, fix.owner, nil},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, cas.expected, cas.state.IsMember(cas.holder, cas.proof))
		})
	}
}

// The size a holder stores is bounded by the limits.
// The numbers are recorded in the plan; the test fails when a change moves them a lot.
func TestState_Record_size(t *testing.T) {
	t.Parallel()

	fix := newFixture(t)

	cases := map[string]struct {
		transitions int
		field       int
		maxBytes    int
	}{
		"10 transitions, typical references":            {10, 16, 45_000},
		"10 transitions, references at the field limit": {10, MaxReferenceFieldLength, 215_000},
		"full chain, references at the field limit":     {MaxChainLength, MaxReferenceFieldLength, 330_000},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			members := make([]HolderReference, 0, MaxMembers)
			for i := range MaxMembers {
				members = append(members, HolderReference{
					Group:    "apis.kcp.io",
					Resource: "apiexports",
					Cluster:  fmt.Sprintf("%0*d", cas.field, i),
					Name:     fmt.Sprintf("%0*d", cas.field, i),
				})
			}

			chain, keys := fix.chain(cas.transitions, members...)
			current := fix.statement(keys[cas.transitions], fix.hash, int64(cas.transitions+1), members...)

			state, err := Verify(fix.hash, Record{
				Anchor:  fix.anchor(),
				Chain:   chain,
				Current: &current,
			}, nil)
			require.NoError(t, err)

			encoded, err := json.Marshal(state.Record())
			require.NoError(t, err)
			t.Logf("%s: %d bytes", title, len(encoded))
			assert.Less(t, len(encoded), cas.maxBytes)
		})
	}
}

// mergeCorpus returns records of one native identity that agree, fork, conflict,
// recover and lie, so that every rule of Merge is reachable from a subset.
func mergeCorpus(t *testing.T) (fixture, []Record) {
	t.Helper()

	fix := newFixture(t)
	hash := fix.hash
	keys := fix.keys

	first := fix.transition(keys[0], keys[1], hash, 2, fix.owner)
	second := fix.transition(keys[1], keys[2], hash, 5, fix.owner, fix.second)
	fork := fix.transition(keys[0], keys[3], hash, 3, fix.owner)

	return fix, []Record{
		{Anchor: fix.anchor()},
		{Anchor: fix.anchor(), Current: new(fix.statement(keys[0], hash, 1, fix.owner))},
		{Anchor: fix.anchor(), Current: new(fix.statement(keys[0], hash, 1, fix.second))},
		{Anchor: fix.anchor(), Chain: []SignedStatement{first}},
		{Anchor: fix.anchor(), Chain: []SignedStatement{first, second}},
		{Anchor: fix.anchor(), Chain: []SignedStatement{first}, Current: new(fix.statement(keys[1], hash, 3, fix.third))},
		{Anchor: fix.anchor(), Chain: []SignedStatement{first}, Current: new(fix.statement(keys[1], hash, 3, fix.second))},
		{Anchor: fix.anchor(), Chain: []SignedStatement{first}, Current: new(fix.statement(keys[1], hash, 4, fix.owner))},
		{Anchor: fix.anchor(), Chain: []SignedStatement{fork}},
		{Anchor: fix.anchor(), Evidence: []SignedStatement{fork, first}},
		{Anchor: fix.anchor(), Chain: []SignedStatement{first, second}, Current: new(fix.statement(keys[2], hash, 6, fix.third))},
		{Anchor: fix.anchor(), Evidence: []SignedStatement{fix.transition(keys[1], keys[4], hash, 7, fix.intruder)}},
		{Anchor: PublicKey(fix.attacker), Current: new(fix.statement(fix.attacker, hash, 99, fix.intruder))},
		{Anchor: PublicKey(fix.attacker), Recovery: fix.recovery(fix.attacker, hash, 99, fix.attacker, fix.intruder)},
		{Anchor: PublicKey(keys[3]), Recovery: fix.recovery(fix.platform, hash, 1, keys[3], fix.owner)},
		{Anchor: PublicKey(keys[4]), Recovery: fix.recovery(fix.platform, hash, 1, keys[4], fix.second)},
		{Anchor: PublicKey(keys[4]), Recovery: fix.recovery(fix.platform, hash, 2, keys[4], fix.second), Current: new(fix.statement(keys[4], hash, 1, fix.third))},
		{Current: new(fix.statement(keys[0], hash, 8, fix.owner))},
		{Anchor: fix.anchor()[:8], Chain: make([]SignedStatement, 3)},
	}
}

// FuzzMerge checks that the merged state depends on the set of records only:
// every byte of the input picks one record of the corpus, so orders and duplicates vary.
func FuzzMerge(f *testing.F) {
	f.Add([]byte{0})
	f.Add([]byte{1, 2})
	f.Add([]byte{2, 1, 1})
	f.Add([]byte{3, 8, 4})
	f.Add([]byte{14, 15, 16, 3})
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18})

	f.Fuzz(func(t *testing.T, picks []byte) {
		fix, corpus := mergeCorpus(t)

		picked := make([]Record, 0, len(picks))
		chosen := make([]bool, len(corpus))
		for _, pick := range picks {
			index := int(pick) % len(corpus)
			picked = append(picked, corpus[index])
			chosen[index] = true
		}
		var canonical []Record
		for index, record := range corpus {
			if chosen[index] {
				canonical = append(canonical, record)
			}
		}

		got := Merge(fix.hash, picked, fix.platformKeys())
		want := Merge(fix.hash, canonical, fix.platformKeys())
		require.Equal(t, want, got, "Merge must not depend on order or duplicates of the records")

		if len(got.Anchor) == 0 {
			return
		}
		again, err := Verify(fix.hash, got.Record(), fix.platformKeys())
		require.NoError(t, err, "a merged state must verify as the record of one holder")
		require.Equal(t, got, again, "storing a merged state and reading it back must not change it")
	})
}
