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

	scenario := newMergeScenario(t, false, func(s mergeScenario) []Seal {
		return []Seal{
			recoverySeal(t, s.hash, s.recoveryA),
			recoverySeal(t, s.hash, s.recoveryB),
		}
	})
	stateOf := func(log Log) State {
		state, err := Verify(scenario.hash, log, scenario.platform)
		require.NoError(t, err)
		return state
	}

	honest := Log{Events: []Event{scenario.inception, scenario.rotate1, scenario.rotate2, scenario.rotate3}}
	stolen := Log{Events: []Event{scenario.inception, scenario.rotate1, scenario.stolen2, scenario.stolen3}}
	recoveredA := Log{Events: []Event{scenario.inception, scenario.rotate1, scenario.recoveryA, scenario.afterA}}
	recoveredB := Log{Events: []Event{scenario.inception, scenario.rotate1, scenario.rotate2, scenario.recoveryB}}
	forked := Log{
		Events: honest.Events[:2],
		Fork:   []Event{scenario.rotate2, scenario.stolen2},
	}

	cases := map[string]struct {
		pin      Pin
		log      Log
		expected bool
	}{
		"the pinned log": {
			pin:      PinOf(stateOf(honest)),
			log:      honest,
			expected: true,
		},
		"a log that extends the pin": {
			pin:      PinOf(stateOf(Log{Events: honest.Events[:2]})),
			log:      honest,
			expected: true,
		},
		// S11
		"a shorter log": {
			pin: PinOf(stateOf(honest)),
			log: Log{Events: honest.Events[:2]},
		},
		"a divergent log": {
			pin: PinOf(stateOf(honest)),
			log: stolen,
		},
		"a divergent log that is longer": {
			pin: PinOf(stateOf(Log{Events: honest.Events[:3]})),
			log: stolen,
		},
		"a pin with the digest of another position": {
			pin: Pin{
				Sequence: 1,
				Digest:   digestOf(t, scenario.rotate2),
			},
			log: honest,
		},
		"a pin with a negative position": {
			pin: Pin{
				Sequence: -1,
				Digest:   digestOf(t, scenario.inception),
			},
			log: honest,
		},
		"the zero pin": {
			log: honest,
		},
		"a pin on a branch a recovery sealed later superseded": {
			pin:      PinOf(stateOf(stolen)),
			log:      recoveredA,
			expected: true,
		},
		"a pin on a recovery a recovery sealed later superseded": {
			pin:      PinOf(stateOf(recoveredA)),
			log:      recoveredB,
			expected: true,
		},
		"a pin below a recovery stays on the chain": {
			pin:      PinOf(stateOf(Log{Events: honest.Events[:2]})),
			log:      recoveredA,
			expected: true,
		},
		// S15
		"an older recovery replayed after a newer one": {
			pin: PinOf(stateOf(recoveredB)),
			log: recoveredA,
		},
		"a branch without the recovery the pin accepted": {
			pin: PinOf(stateOf(recoveredA)),
			log: stolen,
		},
		"a forked log": {
			pin: PinOf(stateOf(Log{Events: honest.Events[:2]})),
			log: forked,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, cas.expected, Extends(cas.pin, stateOf(cas.log)))
		})
	}
}

func TestPinOf(t *testing.T) {
	t.Parallel()

	scenario := newMergeScenario(t, false, func(s mergeScenario) []Seal {
		return []Seal{recoverySeal(t, s.hash, s.recoveryA)}
	})
	state, err := Verify(scenario.hash, Log{Events: []Event{
		scenario.inception,
		scenario.rotate1,
		scenario.recoveryA,
		scenario.afterA,
	}}, scenario.platform)
	require.NoError(t, err)

	assert.Equal(t, Pin{
		Sequence:         3,
		Digest:           digestOf(t, scenario.afterA),
		PlatformSequence: 1,
	}, PinOf(state))
}
