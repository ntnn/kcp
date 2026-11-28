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
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
)

// A log must verify after it went through a holder's status and back.
func TestLogFromStatus(t *testing.T) {
	t.Parallel()

	shared, _ := testKey(50)
	inception := newInception(t, 1, []byte{2, 3}, func(body *Inception) {
		body.Members = nil
		body.SharedMemberKey = shared
	})
	rotate := newRotate(t, inception, 2, []byte{4}, func(body *Rotate) {
		body.Members = []HolderReference{holderRef("a"), holderRef("b")}
	})
	recovery := newRecovery(t, rotate, []byte{5}, nil)
	platform := newPlatform(t, recoverySeal(t, legacyHash, recovery))
	log := Log{
		Events: []Event{inception, rotate, recovery},
		Fork: []Event{
			newRotate(t, recovery, 5, []byte{6}, nil),
			newRotate(t, recovery, 5, []byte{7}, nil),
		},
	}

	status := &identityv1alpha1.HolderStatus{
		Log:  EventsToAPI(log.Events),
		Fork: EventsToAPI(log.Fork),
	}
	encoded, err := json.Marshal(status)
	require.NoError(t, err)
	stored := &identityv1alpha1.HolderStatus{}
	require.NoError(t, json.Unmarshal(encoded, stored))

	restored := LogFromStatus(stored)
	require.Len(t, restored.Events, 3)
	require.Len(t, restored.Fork, 2)
	for position, event := range restored.Events {
		assert.Equal(t, digestOf(t, log.Events[position]), digestOf(t, event), "the digest of event %d survives the status", position)
	}

	state, err := Verify(legacyHash, restored, platform)
	require.NoError(t, err)
	assert.Equal(t, int64(2), state.Sequence)
	assert.Equal(t, int64(1), state.RecoverySeal)
	assert.Len(t, state.Fork, 2)

	assert.Equal(t, Log{}, LogFromStatus(nil))
	assert.Equal(t, Log{}, LogFromStatus(&identityv1alpha1.HolderStatus{}))
}

func TestEventsToAPI_seals(t *testing.T) {
	t.Parallel()

	chain := newChain(t, 1)
	log := newPlatformLog(t,
		certificationSeal(t, legacyHash, chain[0]),
		recoverySeal(t, legacyHash, newRecovery(t, chain[1], []byte{9}, nil)),
	)

	encoded, err := json.Marshal(EventsToAPI(log.Events))
	require.NoError(t, err)
	var stored []identityv1alpha1.Event
	require.NoError(t, json.Unmarshal(encoded, &stored))

	platform, err := VerifyPlatform(Log{Events: EventsFromAPI(stored)})
	require.NoError(t, err, "a platform log verifies after it went through its API form")
	assert.Len(t, platform.certifications(legacyHash), 1)
	assert.Equal(t, int64(2), platform.sealCount)
}

func TestReferenceToAPI(t *testing.T) {
	t.Parallel()

	reference := holderRef("a")
	assert.Equal(t, reference, ReferenceFromAPI(ReferenceToAPI(reference)))
}

func TestPinToAPI(t *testing.T) {
	t.Parallel()

	pin := Pin{
		Sequence:         3,
		Digest:           legacyHash,
		PlatformSequence: 2,
	}
	assert.Equal(t, pin, PinFromAPI(PinToAPI(pin)))
}
