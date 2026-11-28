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
	"crypto/ed25519"
	"encoding/hex"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"

	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
)

// secretWith returns a secret that holds the keys of the seeds.
func secretWith(seeds ...byte) *corev1.Secret {
	secret := &corev1.Secret{Data: map[string][]byte{}}
	for _, seed := range seeds {
		public, _ := testKey(seed)
		value := hex.EncodeToString(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
		secret.Data[SecretKeyPrefix+KeyDigest(public)] = []byte(value)
	}
	return secret
}

func TestReadKeys(t *testing.T) {
	t.Parallel()

	public, private := testKey(7)
	digest := KeyDigest(public)
	seed := hex.EncodeToString(bytes.Repeat([]byte{7}, ed25519.SeedSize))

	cases := map[string]struct {
		secret *corev1.Secret
		held   bool
		err    error
	}{
		"no secret": {},
		"secret without keys": {
			secret: &corev1.Secret{Data: map[string][]byte{"other": []byte("value")}},
		},
		"key": {
			secret: secretWith(7),
			held:   true,
		},
		"key put back with a trailing newline": {
			secret: &corev1.Secret{Data: map[string][]byte{SecretKeyPrefix + digest: []byte(seed + "\n")}},
			held:   true,
		},
		"value that is no hex": {
			secret: &corev1.Secret{Data: map[string][]byte{SecretKeyPrefix + digest: []byte("not hex")}},
			err:    ErrMalformedKey,
		},
		"seed of the wrong size": {
			secret: &corev1.Secret{Data: map[string][]byte{SecretKeyPrefix + digest: []byte(seed[:32])}},
			err:    ErrMalformedKey,
		},
		"key under the name of another key": {
			secret: &corev1.Secret{Data: map[string][]byte{SecretKeyPrefix + keyDigests(8)[0]: []byte(seed)}},
			err:    ErrMalformedKey,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			keys, err := ReadKeys(cas.secret)
			if cas.err != nil {
				require.ErrorIs(t, err, cas.err)
				return
			}
			require.NoError(t, err)

			held, found := keys.Private(digest)
			assert.Equal(t, cas.held, found)
			if cas.held {
				assert.Equal(t, private, held)
			}
		})
	}
}

func TestKeys_Private(t *testing.T) {
	t.Parallel()

	legacy := []byte("legacy key")
	derived, err := DeriveLegacy(legacy)
	require.NoError(t, err)

	secret := secretWith(7)
	secret.Data[apisv1alpha1.SecretKeyAPIExportIdentity] = legacy
	keys, err := ReadKeys(secret)
	require.NoError(t, err)

	_, private := testKey(7)
	held, found := keys.Private(keyDigests(7)[0])
	assert.True(t, found)
	assert.Equal(t, private, held)

	held, found = keys.Private(KeyDigest(publicOf(derived.Next)))
	assert.True(t, found, "the first next key of a legacy identity is derived while the legacy key exists")
	assert.Equal(t, derived.Next, held)

	_, found = keys.Private(KeyDigest(publicOf(derived.Inception)))
	assert.False(t, found, "only the next key is derived")
	_, found = keys.Private(keyDigests(8)[0])
	assert.False(t, found)

	native, err := ReadKeys(secretWith(7))
	require.NoError(t, err)
	_, found = native.Private(KeyDigest(publicOf(derived.Next)))
	assert.False(t, found, "without the legacy key nothing is derived")
}

func TestKeys_Committed(t *testing.T) {
	t.Parallel()

	keys, err := ReadKeys(secretWith(7, 8))
	require.NoError(t, err)
	_, eight := testKey(8)

	private, found := keys.Committed(keyDigests(9, 8, 7))
	assert.True(t, found)
	assert.Equal(t, eight, private, "the first digest the holder has a key for")

	_, found = keys.Committed(keyDigests(9))
	assert.False(t, found)
	_, found = keys.Committed(nil)
	assert.False(t, found)
}

func TestKeys_Spare(t *testing.T) {
	t.Parallel()

	// newChain commits to the keys of the seeds 2, 3 and 4.
	log := Log{Events: newChain(t, 2)}

	cases := map[string]struct {
		seeds    []byte
		expected []string
	}{
		"no key": {},
		"only committed keys": {
			seeds: []byte{3, 4},
		},
		"a key no event committed to": {
			seeds:    []byte{4, 40},
			expected: keyDigests(40),
		},
		"of several the lowest digest": {
			seeds:    []byte{40, 41, 42},
			expected: []string{min(keyDigests(40)[0], keyDigests(41)[0], keyDigests(42)[0])},
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			keys, err := ReadKeys(secretWith(cas.seeds...))
			require.NoError(t, err)

			spare, found := keys.Spare(log)
			if cas.expected == nil {
				assert.False(t, found)
				return
			}
			assert.True(t, found)
			assert.Equal(t, cas.expected[0], spare)
		})
	}
}

func TestKeys_Retired(t *testing.T) {
	t.Parallel()

	inception := newInception(t, 1, []byte{2}, nil)
	// The handover event commits to the successor key 30 and the reserve key 20.
	handover := newRotate(t, inception, 2, []byte{30, 20}, nil)
	// The successor rotates and passes over the reserve key.
	takeover := newRotate(t, handover, 30, []byte{31}, nil)
	// The old holder rotates with its reserve key and keeps a reserve key.
	fallback := newRotate(t, handover, 20, []byte{21, 22}, nil)
	carried := newRotate(t, fallback, 21, []byte{23, 22}, nil)

	cases := map[string]struct {
		log      Log
		seeds    []byte
		expected []string
	}{
		"empty log": {
			seeds: []byte{2},
		},
		"a key the last event commits to is kept": {
			log:   Log{Events: []Event{inception}},
			seeds: []byte{2},
		},
		"a key no event committed to is kept": {
			log:   Log{Events: []Event{inception, handover}},
			seeds: []byte{40},
		},
		"a used key is retired": {
			log:      Log{Events: []Event{inception, handover}},
			seeds:    []byte{2, 20},
			expected: keyDigests(2),
		},
		"a reserve key the successor passed over is retired": {
			log:      Log{Events: []Event{inception, handover, takeover}},
			seeds:    []byte{20},
			expected: keyDigests(20),
		},
		"the used successor key is retired": {
			log:      Log{Events: []Event{inception, handover, takeover}},
			seeds:    []byte{30, 31},
			expected: keyDigests(30),
		},
		"a reserve key committed again is kept": {
			log:      Log{Events: []Event{inception, handover, fallback, carried}},
			seeds:    []byte{20, 21, 22, 23},
			expected: slices.Sorted(slices.Values(keyDigests(20, 21))),
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			keys, err := ReadKeys(secretWith(cas.seeds...))
			require.NoError(t, err)
			assert.Equal(t, cas.expected, keys.Retired(cas.log))
		})
	}
}

func TestAddKey(t *testing.T) {
	t.Parallel()

	public, private := testKey(7)
	secret := &corev1.Secret{}

	digest, err := AddKey(secret, bytes.NewReader(bytes.Repeat([]byte{7}, ed25519.SeedSize)))
	require.NoError(t, err)
	assert.Equal(t, KeyDigest(public), digest)

	keys, err := ReadKeys(secret)
	require.NoError(t, err)
	held, found := keys.Private(digest)
	assert.True(t, found, "a generated key is read back")
	assert.Equal(t, private, held)

	_, err = AddKey(secret, bytes.NewReader([]byte{1, 2, 3}))
	require.Error(t, err, "a short read of randomness generates no key")
	assert.Len(t, secret.Data, 1)
}

func TestDropKeys(t *testing.T) {
	t.Parallel()

	secret := secretWith(7, 8)
	secret.Data[apisv1alpha1.SecretKeyAPIExportIdentity] = []byte("legacy key")

	assert.True(t, DropKeys(secret, keyDigests(7, 9)))
	assert.False(t, DropKeys(secret, keyDigests(7, 9)), "dropping twice changes nothing")
	assert.False(t, DropKeys(secret, nil))

	keys, err := ReadKeys(secret)
	require.NoError(t, err)
	_, found := keys.Private(keyDigests(7)[0])
	assert.False(t, found)
	_, found = keys.Private(keyDigests(8)[0])
	assert.True(t, found)
	assert.Contains(t, secret.Data, apisv1alpha1.SecretKeyAPIExportIdentity, "the legacy key is never dropped")
}

func TestReadKeys_native(t *testing.T) {
	t.Parallel()

	inception := newInception(t, 1, []byte{2}, nil)
	secret := secretWith(2)
	require.NoError(t, SetInception(secret, inception))
	shared, err := AddSharedMemberKey(secret, bytes.NewReader(bytes.Repeat([]byte{50}, ed25519.SeedSize)))
	require.NoError(t, err)
	expectedShared, expectedPrivate := testKey(50)
	assert.Equal(t, expectedShared, shared)

	keys, err := ReadKeys(secret)
	require.NoError(t, err)
	assert.False(t, keys.Legacy())

	stored, found := keys.Inception()
	require.True(t, found)
	assert.Equal(t, digestOf(t, inception), digestOf(t, stored), "the inception event survives the secret")
	_, err = Verify(digestOf(t, inception), Log{Events: []Event{stored}}, Platform{})
	require.NoError(t, err)

	private, found := keys.SharedMember()
	require.True(t, found)
	assert.Equal(t, expectedPrivate, private)

	t.Run("a secret without either has neither", func(t *testing.T) {
		t.Parallel()
		keys, err := ReadKeys(secretWith(2))
		require.NoError(t, err)
		_, found := keys.Inception()
		assert.False(t, found)
		_, found = keys.SharedMember()
		assert.False(t, found)
	})

	t.Run("a legacy key derives both", func(t *testing.T) {
		t.Parallel()
		keys, err := ReadKeys(&corev1.Secret{Data: map[string][]byte{
			apisv1alpha1.SecretKeyAPIExportIdentity: []byte("legacy key"),
		}})
		require.NoError(t, err)
		assert.True(t, keys.Legacy())

		derivedInception, err := LegacyInception([]byte("legacy key"))
		require.NoError(t, err)
		stored, found := keys.Inception()
		require.True(t, found)
		assert.Equal(t, derivedInception, stored)

		derived, err := DeriveLegacy([]byte("legacy key"))
		require.NoError(t, err)
		private, found := keys.SharedMember()
		require.True(t, found)
		assert.Equal(t, derived.SharedMember, private)
	})

	malformed := map[string]*corev1.Secret{
		"inception that is no JSON":         {Data: map[string][]byte{SecretInception: []byte("{")}},
		"event that is no inception":        {Data: map[string][]byte{SecretInception: []byte(`{"recovery":{}}`)}},
		"shared member key that is no seed": {Data: map[string][]byte{SecretSharedMember: []byte("zz")}},
	}
	for title, secret := range malformed {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			_, err := ReadKeys(secret)
			require.ErrorIs(t, err, ErrMalformedKey)
		})
	}
}

func TestSetInception(t *testing.T) {
	t.Parallel()

	chain := newChain(t, 1)
	require.ErrorIs(t, SetInception(&corev1.Secret{}, chain[1]), ErrMalformedEvent, "only an inception event starts a log")

	secret := &corev1.Secret{}
	require.NoError(t, SetInception(secret, chain[0]))
	assert.Contains(t, secret.Data, SecretInception)
}

func TestAddSharedMemberKey(t *testing.T) {
	t.Parallel()

	secret := &corev1.Secret{}
	_, err := AddSharedMemberKey(secret, bytes.NewReader([]byte{1, 2, 3}))
	require.Error(t, err, "a short read of randomness generates no key")
	assert.Empty(t, secret.Data)
}
