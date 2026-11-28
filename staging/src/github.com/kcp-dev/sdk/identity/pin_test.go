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

	scenario := newMergeScenario(t, false, nil)
	sealA := recoverySeal(t, scenario.hash, scenario.recoveryA)
	sealB := recoverySeal(t, scenario.hash, scenario.recoveryB)
	// The platform log grows: first no seal, then the seal of recovery A, then that of B.
	// A log is verified against the platform log of the shard that looks at it.
	stateOf := func(log Log, seals ...Seal) State {
		state, err := Verify(scenario.hash, log, newPlatform(t, seals...))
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
		state    State
		expected bool
	}{
		"the pinned log": {
			pin:      PinOf(stateOf(honest)),
			state:    stateOf(honest),
			expected: true,
		},
		"a log that extends the pin": {
			pin:      PinOf(stateOf(Log{Events: honest.Events[:2]})),
			state:    stateOf(honest),
			expected: true,
		},
		// S11
		"a shorter log": {
			pin:   PinOf(stateOf(honest)),
			state: stateOf(Log{Events: honest.Events[:2]}),
		},
		"a divergent log": {
			pin:   PinOf(stateOf(honest)),
			state: stateOf(stolen),
		},
		"a divergent log that is longer": {
			pin:   PinOf(stateOf(Log{Events: honest.Events[:3]})),
			state: stateOf(stolen),
		},
		"a pin with the digest of another position": {
			pin: Pin{
				Sequence: 1,
				Digest:   digestOf(t, scenario.rotate2),
			},
			state: stateOf(honest),
		},
		"a pin with a negative position": {
			pin: Pin{
				Sequence: -1,
				Digest:   digestOf(t, scenario.inception),
			},
			state: stateOf(honest),
		},
		"the zero pin": {
			state: stateOf(honest),
		},
		"a pin on a branch a recovery sealed later superseded": {
			pin:      PinOf(stateOf(stolen)),
			state:    stateOf(recoveredA, sealA),
			expected: true,
		},
		"a pin on a recovery a recovery sealed later superseded": {
			pin:      PinOf(stateOf(recoveredA, sealA)),
			state:    stateOf(recoveredB, sealA, sealB),
			expected: true,
		},
		"a pin below a recovery stays on the chain": {
			pin:      PinOf(stateOf(Log{Events: honest.Events[:2]})),
			state:    stateOf(recoveredA, sealA),
			expected: true,
		},
		// S15, A8: a shard with an older platform log file still verifies the older
		// recovery. A binding that accepted the newer one does not go back.
		"an older recovery replayed after a newer one": {
			pin:   PinOf(stateOf(recoveredB, sealA, sealB)),
			state: stateOf(recoveredA, sealA),
		},
		"a branch without the recovery the pin accepted": {
			pin:   PinOf(stateOf(recoveredA, sealA)),
			state: stateOf(stolen),
		},
		"a forked log": {
			pin:   PinOf(stateOf(Log{Events: honest.Events[:2]})),
			state: stateOf(forked),
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, cas.expected, Extends(cas.pin, cas.state))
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
