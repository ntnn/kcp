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

	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
)

func TestStoreRecord(t *testing.T) {
	t.Parallel()

	fix := newFixture(t)
	hash := fix.hash
	keys := fix.keys
	first := fix.transition(keys[0], keys[1], hash, 2, fix.owner)

	cases := map[string]Record{
		"anchor only": {Anchor: fix.anchor()},
		"chain and statement": {
			Anchor:  fix.anchor(),
			Chain:   []SignedStatement{first},
			Current: new(fix.statement(keys[1], hash, 3, fix.owner, fix.second)),
		},
		"fork evidence": {
			Anchor:   fix.anchor(),
			Evidence: []SignedStatement{first, fix.transition(keys[0], keys[2], hash, 2, fix.owner)},
		},
		"recovery": {
			Anchor:   PublicKey(keys[3]),
			Recovery: fix.recovery(fix.platform, hash, 1, keys[3], fix.owner),
			Current:  new(fix.statement(keys[3], hash, 1)),
		},
	}

	for title, record := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			want, err := Verify(hash, record, fix.platformKeys())
			require.NoError(t, err)

			status := &identityv1alpha1.HolderStatus{
				KeyOffer:      &identityv1alpha1.KeyOffer{Generation: 7},
				MembersDigest: "digest",
				Current:       &identityv1alpha1.Statement{Generation: 99},
			}
			StoreRecord(status, want.Record())

			got, err := Verify(hash, RecordFromAPI(status), fix.platformKeys())
			require.NoError(t, err, "a record must still verify after it went through the API types")
			assert.Equal(t, want, got)
			assert.Equal(t, int64(7), status.KeyOffer.Generation, "fields that are not part of a record are kept")
			assert.Equal(t, "digest", status.MembersDigest)
		})
	}
}

func TestStoreRecord_certification(t *testing.T) {
	t.Parallel()

	fix := newFixture(t)
	want, err := Verify(fix.legacyHash, Record{
		Anchor:        fix.anchor(),
		Certification: fix.certification(fix.platform, fix.legacyHash, fix.anchor()),
	}, fix.platformKeys())
	require.NoError(t, err)

	status := &identityv1alpha1.HolderStatus{}
	StoreRecord(status, want.Record())

	got, err := Verify(fix.legacyHash, RecordFromAPI(status), fix.platformKeys())
	require.NoError(t, err)
	assert.Equal(t, AnchorCertified, got.AnchorStatus)
}

func TestRecordFromAPI(t *testing.T) {
	t.Parallel()

	assert.Equal(t, Record{}, RecordFromAPI(nil), "a holder without status publishes nothing")
}

func TestPinToAPI(t *testing.T) {
	t.Parallel()

	fix := newFixture(t)
	state := Merge(fix.hash, []Record{{
		Anchor:  fix.anchor(),
		Chain:   []SignedStatement{fix.transition(fix.keys[0], fix.keys[1], fix.hash, 2, fix.owner)},
		Current: new(fix.statement(fix.keys[1], fix.hash, 3, fix.owner)),
	}}, nil)
	pin, err := PinOf(state)
	require.NoError(t, err)

	assert.Equal(t, pin, PinFromAPI(PinToAPI(pin)))
}
