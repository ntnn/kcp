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
	"cmp"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mergeScenario is one identity with a fork, branches and recoveries.
//
//	inception - rotate1 - rotate2 - rotate3
//	                    \ stolen2 - stolen3
//	                    \ recoveryA - afterA
//	                              \ (rotate2 -) recoveryB
//	          \ unsealed
type mergeScenario struct {
	hash      string
	platform  Platform
	inception Event
	rotate1   Event
	rotate2   Event
	rotate3   Event
	// stolen2 competes with rotate2, signed by the same key.
	stolen2 Event
	stolen3 Event
	// recoveryA replaces position 2 and is sealed first.
	recoveryA Event
	afterA    Event
	// recoveryB replaces position 3 after rotate2 and is sealed last.
	recoveryB Event
	// unsealed is a recovery event the platform log does not seal.
	unsealed Event
	// uncommitted follows rotate3 but reveals a key rotate3 did not commit to.
	uncommitted Event
	// orphan follows an event that is in no log.
	orphan Event
	// foreign is the inception event of another log.
	foreign Event
}

// newMergeScenario builds the scenario for a native identity,
// or for the legacy hash when legacy is set. seals selects what the platform log seals.
func newMergeScenario(t *testing.T, legacy bool, seals func(scenario mergeScenario) []Seal) mergeScenario {
	t.Helper()

	var scenario mergeScenario
	scenario.inception = newInception(t, 1, []byte{2}, nil)
	scenario.hash = digestOf(t, scenario.inception)
	if legacy {
		scenario.hash = legacyHash
	}
	scenario.rotate1 = newRotate(t, scenario.inception, 2, []byte{3}, nil)
	scenario.rotate2 = newRotate(t, scenario.rotate1, 3, []byte{4}, nil)
	scenario.rotate3 = newRotate(t, scenario.rotate2, 4, []byte{5}, nil)
	scenario.stolen2 = newRotate(t, scenario.rotate1, 3, []byte{66}, func(body *Rotate) {
		body.Members = []HolderReference{holderRef("attacker")}
	})
	scenario.stolen3 = newRotate(t, scenario.stolen2, 66, []byte{67}, nil)
	scenario.recoveryA = newRecovery(t, scenario.rotate1, []byte{70}, nil)
	scenario.afterA = newRotate(t, scenario.recoveryA, 70, []byte{71}, nil)
	scenario.recoveryB = newRecovery(t, scenario.rotate2, []byte{80}, nil)
	scenario.unsealed = newRecovery(t, scenario.inception, []byte{90}, nil)
	scenario.uncommitted = newRotate(t, scenario.rotate3, 99, []byte{98}, nil)
	scenario.orphan = newRotate(t, scenario.uncommitted, 98, []byte{97}, nil)
	scenario.foreign = newInception(t, 60, []byte{61}, nil)

	if seals != nil {
		scenario.platform = newPlatform(t, seals(scenario)...)
	}
	return scenario
}

func (scenario mergeScenario) all() []Event {
	return []Event{
		scenario.inception,
		scenario.rotate1,
		scenario.rotate2,
		scenario.rotate3,
		scenario.stolen2,
		scenario.stolen3,
		scenario.recoveryA,
		scenario.afterA,
		scenario.recoveryB,
		scenario.unsealed,
		scenario.uncommitted,
		scenario.orphan,
		scenario.foreign,
	}
}

// sortedFork returns events in the order Merge keeps fork evidence in.
func sortedFork(t *testing.T, events ...Event) []Event {
	t.Helper()
	slices.SortFunc(events, func(a, b Event) int {
		return cmp.Compare(digestOf(t, a), digestOf(t, b))
	})
	return events
}

func TestMerge(t *testing.T) {
	t.Parallel()

	bothSeals := func(scenario mergeScenario) []Seal {
		return []Seal{
			recoverySeal(t, scenario.hash, scenario.recoveryA),
			recoverySeal(t, scenario.hash, scenario.recoveryB),
		}
	}
	onlyA := func(scenario mergeScenario) []Seal {
		return []Seal{recoverySeal(t, scenario.hash, scenario.recoveryA)}
	}
	reversed := func(scenario mergeScenario) []Seal {
		return []Seal{
			recoverySeal(t, scenario.hash, scenario.recoveryB),
			recoverySeal(t, scenario.hash, scenario.recoveryA),
		}
	}

	cases := map[string]struct {
		seals    func(mergeScenario) []Seal
		logs     func(mergeScenario) []Log
		expected func(*testing.T, mergeScenario) Log
		// err is what Verify says of the merged log, nil when it verifies.
		err error
	}{
		"no log": {
			logs: func(mergeScenario) []Log { return nil },
			expected: func(*testing.T, mergeScenario) Log {
				return Log{}
			},
		},
		"the longest of several prefixes": {
			logs: func(s mergeScenario) []Log {
				return []Log{
					{Events: []Event{s.inception, s.rotate1}},
					{Events: []Event{s.inception, s.rotate1, s.rotate2, s.rotate3}},
					{Events: []Event{s.inception}},
				}
			},
			expected: func(_ *testing.T, s mergeScenario) Log {
				return Log{Events: []Event{s.inception, s.rotate1, s.rotate2, s.rotate3}}
			},
		},
		"events of one chain spread over logs in any order": {
			logs: func(s mergeScenario) []Log {
				return []Log{
					{Events: []Event{s.rotate3, s.rotate1}},
					{Events: []Event{s.rotate2, s.inception}},
				}
			},
			expected: func(_ *testing.T, s mergeScenario) Log {
				return Log{Events: []Event{s.inception, s.rotate1, s.rotate2, s.rotate3}}
			},
		},
		"events that do not verify are dropped": {
			logs: func(s mergeScenario) []Log {
				return []Log{{Events: []Event{
					s.inception, s.rotate1, s.rotate2, s.rotate3,
					s.uncommitted, s.orphan, s.unsealed,
					{},
				}}}
			},
			expected: func(_ *testing.T, s mergeScenario) Log {
				return Log{Events: []Event{s.inception, s.rotate1, s.rotate2, s.rotate3}}
			},
		},
		"a chain with a gap ends at the gap": {
			logs: func(s mergeScenario) []Log {
				return []Log{{Events: []Event{s.inception, s.rotate1, s.rotate3}}}
			},
			expected: func(_ *testing.T, s mergeScenario) Log {
				return Log{Events: []Event{s.inception, s.rotate1}}
			},
		},
		"no chain without the inception event": {
			logs: func(s mergeScenario) []Log {
				return []Log{{Events: []Event{s.rotate1, s.rotate2}}}
			},
			expected: func(*testing.T, mergeScenario) Log {
				return Log{}
			},
		},
		"two rotate events at one position are a fork": {
			logs: func(s mergeScenario) []Log {
				return []Log{
					{Events: []Event{s.inception, s.rotate1, s.rotate2, s.rotate3}},
					{Events: []Event{s.inception, s.rotate1, s.stolen2, s.stolen3}},
				}
			},
			expected: func(t *testing.T, s mergeScenario) Log {
				t.Helper()
				return Log{
					Events: []Event{s.inception, s.rotate1},
					Fork:   sortedFork(t, s.rotate2, s.stolen2),
				}
			},
		},
		"the fork in the other order": {
			logs: func(s mergeScenario) []Log {
				return []Log{
					{Events: []Event{s.inception, s.rotate1, s.stolen2, s.stolen3}},
					{Events: []Event{s.inception, s.rotate1, s.rotate2, s.rotate3}},
				}
			},
			expected: func(t *testing.T, s mergeScenario) Log {
				t.Helper()
				return Log{
					Events: []Event{s.inception, s.rotate1},
					Fork:   sortedFork(t, s.rotate2, s.stolen2),
				}
			},
		},
		"fork evidence of one log meets nothing new": {
			logs: func(s mergeScenario) []Log {
				return []Log{{
					Events: []Event{s.inception, s.rotate1},
					Fork:   []Event{s.stolen2, s.rotate2},
				}}
			},
			expected: func(t *testing.T, s mergeScenario) Log {
				t.Helper()
				return Log{
					Events: []Event{s.inception, s.rotate1},
					Fork:   sortedFork(t, s.rotate2, s.stolen2),
				}
			},
		},
		"an unsealed recovery is not applied": {
			logs: func(s mergeScenario) []Log {
				return []Log{{Events: []Event{s.inception, s.rotate1, s.rotate2, s.recoveryA, s.afterA, s.unsealed}}}
			},
			expected: func(_ *testing.T, s mergeScenario) Log {
				return Log{Events: []Event{s.inception, s.rotate1, s.rotate2}}
			},
		},
		"a recovery supersedes a fork": {
			seals: onlyA,
			logs: func(s mergeScenario) []Log {
				return []Log{
					{Events: []Event{s.inception, s.rotate1, s.rotate2}},
					{Events: []Event{s.inception, s.rotate1, s.stolen2}},
					{Events: []Event{s.inception, s.rotate1, s.recoveryA}},
				}
			},
			expected: func(_ *testing.T, s mergeScenario) Log {
				return Log{Events: []Event{s.inception, s.rotate1, s.recoveryA}}
			},
		},
		"a recovery supersedes a branch two rotations deep": {
			seals: onlyA,
			logs: func(s mergeScenario) []Log {
				return []Log{
					{Events: []Event{s.inception, s.rotate1, s.stolen2, s.stolen3}},
					{Events: []Event{s.inception, s.rotate1, s.recoveryA, s.afterA}},
				}
			},
			expected: func(_ *testing.T, s mergeScenario) Log {
				return Log{Events: []Event{s.inception, s.rotate1, s.recoveryA, s.afterA}}
			},
		},
		"a recovery sealed later supersedes an older recovery": {
			seals: bothSeals,
			logs: func(s mergeScenario) []Log {
				return []Log{
					{Events: []Event{s.inception, s.rotate1, s.recoveryA, s.afterA}},
					{Events: []Event{s.inception, s.rotate1, s.rotate2, s.recoveryB}},
				}
			},
			expected: func(_ *testing.T, s mergeScenario) Log {
				return Log{Events: []Event{s.inception, s.rotate1, s.rotate2, s.recoveryB}}
			},
		},
		"the order of the seals decides, not the position": {
			seals: reversed,
			logs: func(s mergeScenario) []Log {
				return []Log{
					{Events: []Event{s.inception, s.rotate1, s.recoveryA, s.afterA}},
					{Events: []Event{s.inception, s.rotate1, s.rotate2, s.recoveryB}},
				}
			},
			expected: func(_ *testing.T, s mergeScenario) Log {
				return Log{Events: []Event{s.inception, s.rotate1, s.recoveryA, s.afterA}}
			},
		},
		"a different event below a recovery is dropped": {
			seals: func(s mergeScenario) []Seal {
				return []Seal{recoverySeal(t, s.hash, s.recoveryB)}
			},
			logs: func(s mergeScenario) []Log {
				return []Log{
					{Events: []Event{s.inception, s.rotate1, s.stolen2, s.stolen3}},
					{Events: []Event{s.inception, s.rotate1, s.rotate2, s.recoveryB}},
				}
			},
			expected: func(_ *testing.T, s mergeScenario) Log {
				return Log{Events: []Event{s.inception, s.rotate1, s.rotate2, s.recoveryB}}
			},
		},
		"a recovery without its predecessor chain is not applied": {
			seals: bothSeals,
			logs: func(s mergeScenario) []Log {
				return []Log{{Events: []Event{s.inception, s.rotate1, s.recoveryB}}}
			},
			expected: func(_ *testing.T, s mergeScenario) Log {
				return Log{Events: []Event{s.inception, s.rotate1}}
			},
			// The chain that is left is from before the sealed recovery.
			err: ErrRecoveryMissing,
		},
		"a recovery whose predecessor is not a valid event is not applied": {
			seals: func(s mergeScenario) []Seal {
				onOrphan := newRecovery(t, s.uncommitted, []byte{9}, nil)
				return []Seal{recoverySeal(t, s.hash, onOrphan)}
			},
			logs: func(s mergeScenario) []Log {
				return []Log{{Events: []Event{
					s.inception, s.rotate1, s.rotate2, s.rotate3, s.uncommitted,
					newRecovery(t, s.uncommitted, []byte{9}, nil),
				}}}
			},
			expected: func(_ *testing.T, s mergeScenario) Log {
				return Log{Events: []Event{s.inception, s.rotate1, s.rotate2, s.rotate3}}
			},
			err: ErrRecoveryMissing,
		},
	}

	for title, cas := range cases {
		for _, legacy := range []bool{false, true} {
			t.Run(title+"/legacy="+strconv.FormatBool(legacy), func(t *testing.T) {
				t.Parallel()

				scenario := newMergeScenario(t, legacy, cas.seals)
				merged := Merge(scenario.hash, scenario.platform, cas.logs(scenario)...)
				assert.Equal(t, cas.expected(t, scenario), merged)

				if len(merged.Events) > 0 {
					_, err := Verify(scenario.hash, merged, scenario.platform)
					require.ErrorIs(t, err, cas.err, "a merged log verifies, unless it lacks a sealed recovery")
				}
			})
		}
	}
}

func TestMerge_competitors(t *testing.T) {
	t.Parallel()

	scenario := newMergeScenario(t, false, nil)
	third := newRotate(t, scenario.rotate1, 3, []byte{55}, func(body *Rotate) {
		body.Members = []HolderReference{holderRef("third")}
	})
	evidence := sortedFork(t, scenario.rotate2, scenario.stolen2, third)[:2]
	base := []Event{scenario.inception, scenario.rotate1}

	merged := Merge(scenario.hash, Platform{},
		Log{Events: append(slices.Clone(base), scenario.rotate2)},
		Log{Events: append(slices.Clone(base), scenario.stolen2)},
		Log{Events: append(slices.Clone(base), third)},
	)
	assert.Equal(t, Log{
		Events: base,
		Fork:   evidence,
	}, merged, "of three competing events the two with the lowest digests are kept")

	// Each holder keeps two events only. Merging what two holders kept
	// must give what merging everything gives.
	first := Merge(scenario.hash, Platform{}, Log{Events: append(slices.Clone(base), scenario.rotate2, scenario.stolen2)})
	second := Merge(scenario.hash, Platform{}, Log{Events: append(slices.Clone(base), scenario.stolen2, third)})
	assert.Equal(t, merged, Merge(scenario.hash, Platform{}, first, second))
}

func TestMerge_signatures(t *testing.T) {
	t.Parallel()

	scenario := newMergeScenario(t, false, nil)
	forged := scenario.rotate1
	forged.Signature = slices.Clone(scenario.rotate1.Signature)
	forged.Signature[0] ^= 0xff
	signedRecovery := scenario.unsealed
	signedRecovery.Signature = []byte{1}

	merged := Merge(scenario.hash, Platform{},
		Log{Events: []Event{scenario.inception, forged, signedRecovery}},
		Log{Events: []Event{scenario.inception, scenario.rotate1}},
	)
	assert.Equal(t, Log{Events: []Event{scenario.inception, scenario.rotate1}}, merged,
		"a copy with a signature that does not verify never replaces the event")
}

func TestMerge_limit(t *testing.T) {
	t.Parallel()

	chain := newChain(t, MaxEvents)
	hash := digestOf(t, chain[0])

	merged := Merge(hash, Platform{}, Log{Events: chain})
	assert.Equal(t, Log{Events: chain[:MaxEvents]}, merged, "an event above the maximum is dropped")
}

func TestMerge_legacy(t *testing.T) {
	t.Parallel()

	chain := newChain(t, 1)
	otherInception := newInception(t, 60, []byte{61}, nil)
	other := []Event{otherInception, newRotate(t, otherInception, 61, []byte{62}, nil)}
	recovery := newRecovery(t, other[1], []byte{9}, nil)
	inceptions := sortedFork(t, chain[0], otherInception)

	cases := map[string]struct {
		seals    []Seal
		logs     []Log
		expected Log
		kind     Kind
		err      error
	}{
		"holders with one inception event share one log": {
			logs: []Log{
				{Events: chain[:1]},
				{Events: chain},
			},
			expected: Log{Events: chain},
			kind:     KindUnverified,
		},
		"logs from different inception events invalidate the identity": {
			logs: []Log{
				{Events: chain},
				{Events: other},
			},
			expected: Log{Fork: inceptions},
			kind:     KindUnverified,
		},
		"a certification selects its inception event": {
			seals: []Seal{certificationSeal(t, legacyHash, otherInception)},
			logs: []Log{
				{Events: chain},
				{Events: other},
			},
			expected: Log{Events: other},
			kind:     KindCertified,
		},
		"a certified inception event that no holder has leaves no log": {
			seals:    []Seal{certificationSeal(t, legacyHash, otherInception)},
			logs:     []Log{{Events: chain}},
			expected: Log{},
		},
		"two certifications are refused by Verify": {
			seals: []Seal{
				certificationSeal(t, legacyHash, chain[0]),
				certificationSeal(t, legacyHash, otherInception),
			},
			logs: []Log{
				{Events: chain},
				{Events: other},
			},
			expected: Log{Events: eventsFrom(inceptions[0], chain, other)},
			err:      ErrConflictingCertification,
		},
		"a recovery sealed after two certifications selects its chain": {
			seals: []Seal{
				certificationSeal(t, legacyHash, chain[0]),
				certificationSeal(t, legacyHash, otherInception),
				recoverySeal(t, legacyHash, recovery),
			},
			logs: []Log{
				{Events: chain},
				{Events: append(slices.Clone(other), recovery)},
			},
			expected: Log{Events: append(slices.Clone(other), recovery)},
			kind:     KindCertified,
		},
		"a recovery resolves logs from different inception events": {
			seals: []Seal{recoverySeal(t, legacyHash, recovery)},
			logs: []Log{
				{Events: chain},
				{Events: append(slices.Clone(other), recovery)},
			},
			expected: Log{Events: append(slices.Clone(other), recovery)},
			kind:     KindCertified,
		},
		"a certification sealed after a recovery on another chain wins": {
			seals: []Seal{
				recoverySeal(t, legacyHash, recovery),
				certificationSeal(t, legacyHash, chain[0]),
			},
			logs: []Log{
				{Events: chain},
				{Events: append(slices.Clone(other), recovery)},
			},
			expected: Log{Events: chain},
			kind:     KindCertified,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			platform := newPlatform(t, cas.seals...)
			merged := Merge(legacyHash, platform, cas.logs...)
			assert.Equal(t, cas.expected, merged)
			slices.Reverse(cas.logs)
			assert.Equal(t, cas.expected, Merge(legacyHash, platform, cas.logs...), "the order of the logs does not matter")

			if len(merged.Events) == 0 && len(merged.Fork) == 0 {
				return
			}
			state, err := Verify(legacyHash, merged, platform)
			if cas.err != nil {
				require.ErrorIs(t, err, cas.err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, cas.kind, state.Kind)
			assert.Equal(t, len(merged.Fork) == 0, state.Valid())
		})
	}
}

// eventsFrom returns the chain that starts at inception.
func eventsFrom(inception Event, chains ...[]Event) []Event {
	for _, chain := range chains {
		if bytes.Equal(chain[0].Signature, inception.Signature) {
			return chain
		}
	}
	return nil
}

// TestMerge_size records the size of a log as a holder's status stores it.
func TestMerge_size(t *testing.T) {
	t.Parallel()

	const rotations = 30
	members := make([]HolderReference, 0, MaxMembers)
	for index := range MaxMembers {
		members = append(members, HolderReference{
			Group:    "apis.kcp.io",
			Resource: "apiexports",
			Cluster:  "2vhkvpkzcr6qmpib",
			Name:     "widgets.example.kcp.io-" + strconv.Itoa(index),
		})
	}
	shared, _ := testKey(50)
	events := []Event{newInception(t, 1, []byte{2, 100}, func(body *Inception) {
		body.Members = members
		body.SharedMemberKey = shared
	})}
	for position := 1; position <= rotations; position++ {
		seed := byte(position + 1)
		events = append(events, newRotate(t, events[position-1], seed, []byte{seed + 1, 100}, nil))
	}

	merged := Merge(digestOf(t, events[0]), Platform{}, Log{Events: events})
	require.Len(t, merged.Events, rotations+1)

	encoded, err := json.Marshal(merged)
	require.NoError(t, err)
	t.Logf("log with %d rotate events, %d members, 2 next key digests and a shared member key: %d bytes of JSON", rotations, MaxMembers, len(encoded))
	// etcd refuses objects above 1.5 MiB by default. A log at MaxEvents is about
	// four times the measured one and must leave room for the rest of the object.
	assert.Less(t, len(encoded)*MaxEvents/(rotations+1), 512*1024)
}

// FuzzMerge checks that the result of Merge depends on the set of events only:
// not on their order, on duplicates or on how they are spread over logs,
// and that merging is idempotent and yields a log that verifies.
func FuzzMerge(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3}, false)
	f.Add([]byte{0, 1, 2, 4, 3, 5}, false)
	f.Add([]byte{0, 1, 4, 5, 6, 7, 2, 8}, true)
	f.Add([]byte{12, 0, 1, 2, 3, 9, 10, 11}, true)
	f.Add([]byte{8, 7, 6, 5, 4, 3, 2, 1, 0, 0, 1, 2}, false)

	f.Fuzz(func(t *testing.T, picks []byte, legacy bool) {
		scenario := newMergeScenario(t, legacy, func(s mergeScenario) []Seal {
			return []Seal{
				recoverySeal(t, s.hash, s.recoveryA),
				recoverySeal(t, s.hash, s.recoveryB),
			}
		})
		pool := scenario.all()

		const logCount = 3
		logs := make([]Log, logCount, logCount+1)
		set := make([]Event, 0, len(picks))
		for index, pick := range picks {
			event := pool[int(pick)%len(pool)]
			// The upper bits decide whether the event arrives as fork evidence.
			log := &logs[index%logCount]
			if pick >= 128 {
				log.Fork = append(log.Fork, event)
			} else {
				log.Events = append(log.Events, event)
			}
			set = append(set, event)
		}

		merged := Merge(scenario.hash, scenario.platform, logs...)

		shuffled := make([]Log, 0, 2*logCount)
		for _, log := range slices.Backward(logs) {
			events := slices.Clone(log.Events)
			slices.Reverse(events)
			shuffled = append(shuffled, Log{
				Events: slices.Clone(log.Fork),
				Fork:   events,
			})
		}
		shuffled = append(shuffled, logs...)
		require.Equal(t, merged, Merge(scenario.hash, scenario.platform, shuffled...), "order and duplicates change the result")

		require.Equal(t, merged, Merge(scenario.hash, scenario.platform, Log{Events: set}), "the spread over logs changes the result")
		require.Equal(t, merged, Merge(scenario.hash, scenario.platform, merged), "merging is not idempotent")
		require.Equal(t, merged, Merge(scenario.hash, scenario.platform, append(logs, merged)...), "a merged log changes the result")

		if len(merged.Events) == 0 && len(merged.Fork) == 0 {
			return
		}
		// A log from before the recovery sealed last is all that is left
		// when the events of that recovery or of the chain below it are missing.
		_, err := Verify(scenario.hash, merged, scenario.platform)
		if !errors.Is(err, ErrRecoveryMissing) {
			require.NoError(t, err, "a merged log does not verify")
		}
	})
}
