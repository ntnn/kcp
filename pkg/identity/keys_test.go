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
	"encoding/hex"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"

	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
)

func legacySecret(key string) *corev1.Secret {
	return &corev1.Secret{
		Data: map[string][]byte{
			apisv1alpha1.SecretKeyAPIExportIdentity: []byte(key),
		},
	}
}

func TestDeriveLegacyMasterKey(t *testing.T) {
	t.Parallel()

	first, err := DeriveLegacyMasterKey([]byte("legacy-key-a"))
	require.NoError(t, err)
	again, err := DeriveLegacyMasterKey([]byte("legacy-key-a"))
	require.NoError(t, err)
	other, err := DeriveLegacyMasterKey([]byte("legacy-key-b"))
	require.NoError(t, err)

	assert.Equal(t, first, again, "every holder of one legacy key must derive the same master key")
	assert.NotEqual(t, first, other, "two legacy keys must give two master keys")
	assert.Equal(t,
		"f0184d867ebc8b6f33a1bdc97a1888e235ca7d2ae2b1793ec3e4995833fa9e15",
		hex.EncodeToString(first.Seed()),
		"the derivation is part of the format: changing it changes every legacy anchor",
	)

	_, err = DeriveLegacyMasterKey(nil)
	require.Error(t, err, "an empty legacy key must not derive a key")
}

func TestLegacyMasterKey(t *testing.T) {
	t.Parallel()

	derived, err := DeriveLegacyMasterKey([]byte("legacy-key-a"))
	require.NoError(t, err)

	fromSecret, err := LegacyMasterKey(legacySecret("legacy-key-a"))
	require.NoError(t, err)
	assert.Equal(t, derived, fromSecret)

	_, err = LegacyMasterKey(&corev1.Secret{})
	require.ErrorIs(t, err, ErrNoKey)
}

func TestReadKey(t *testing.T) {
	t.Parallel()

	_, key := testKey(t, 1)

	cases := map[string]struct {
		data    map[string][]byte
		wantErr bool
		noKey   bool
	}{
		"written key":   {map[string][]byte{SecretKeyMaster: EncodePrivateKey(key)}, false, false},
		"missing entry": {map[string][]byte{}, true, true},
		"nil data":      {nil, true, true},
		"not base64":    {map[string][]byte{SecretKeyMaster: []byte("%%%")}, true, false},
		"short seed":    {map[string][]byte{SecretKeyMaster: []byte("c2hvcnQ=")}, true, false},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			got, err := ReadKey(&corev1.Secret{Data: cas.data}, SecretKeyMaster)
			if !cas.wantErr {
				require.NoError(t, err)
				assert.Equal(t, key, got)
				return
			}
			require.Error(t, err)
			assert.Equal(t, cas.noKey, errors.Is(err, ErrNoKey), "only a missing entry is ErrNoKey")
		})
	}
}

func TestWriteKey(t *testing.T) {
	t.Parallel()

	_, key := testKey(t, 1)
	secret := &corev1.Secret{}

	WriteKey(secret, SecretKeyMaster, key)

	got, err := ReadKey(secret, SecretKeyMaster)
	require.NoError(t, err)
	assert.Equal(t, key, got)
}

func TestPromoteNextKey(t *testing.T) {
	t.Parallel()

	_, old := testKey(t, 1)
	_, next := testKey(t, 2)

	secret := legacySecret("legacy-key-a")
	WriteKey(secret, SecretKeyMaster, old)

	require.ErrorIs(t, PromoteNextKey(secret), ErrNoKey, "nothing to promote without a next key")

	WriteKey(secret, SecretKeyNextMaster, next)
	require.NoError(t, PromoteNextKey(secret))

	got, err := ReadKey(secret, SecretKeyMaster)
	require.NoError(t, err)
	assert.Equal(t, next, got, "the next key is the master key after the promotion")
	assert.NotContains(t, secret.Data, SecretKeyNextMaster)
	assert.Contains(t, secret.Data, apisv1alpha1.SecretKeyAPIExportIdentity, "the legacy entry stays for the gate-off fallback")
}

func TestDeleteKey(t *testing.T) {
	t.Parallel()

	_, key := testKey(t, 1)
	secret := &corev1.Secret{}
	WriteKey(secret, SecretKeyMaster, key)

	assert.True(t, DeleteKey(secret, SecretKeyMaster))
	assert.False(t, DeleteKey(secret, SecretKeyMaster), "a second delete changes nothing")
	assert.NotContains(t, secret.Data, SecretKeyMaster)
}

func TestGenerateMasterKey(t *testing.T) {
	t.Parallel()

	first, err := GenerateMasterKey()
	require.NoError(t, err)
	second, err := GenerateMasterKey()
	require.NoError(t, err)

	assert.NotEqual(t, first, second)

	decoded, err := DecodePrivateKey(EncodePrivateKey(first))
	require.NoError(t, err)
	assert.Equal(t, first, decoded)
}

func TestNativeHash(t *testing.T) {
	t.Parallel()

	public, _ := testKey(t, 1)

	// sha256 of the prefix and the 32 raw bytes of the public key, checked with sha256sum.
	assert.Equal(t, "421823529cf2a7c3823888520337e63cbbba524b9e1c54a6c99292e3257de93b", NativeHash(public))
}

// A native anchor is public.
// Without the refusal anyone could store it as a legacy key and get the hash of the native identity.
func TestIdentityHash_refusesNativeAnchor(t *testing.T) {
	t.Parallel()

	public, _ := testKey(t, 1)
	secret := &corev1.Secret{
		Data: map[string][]byte{
			apisv1alpha1.SecretKeyAPIExportIdentity: append([]byte(nativeAnchorPrefix), public...),
		},
	}

	_, err := IdentityHash(secret)
	require.Error(t, err)

	secret.Data[apisv1alpha1.SecretKeyAPIExportIdentity] = public
	hash, err := IdentityHash(secret)
	require.NoError(t, err)
	assert.NotEqual(t, NativeHash(public), hash, "the bare anchor as legacy key must not give the native hash")
}
