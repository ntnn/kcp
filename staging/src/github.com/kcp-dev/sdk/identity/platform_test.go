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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func platformKeyPEM(t *testing.T) (ed25519.PublicKey, []byte) {
	t.Helper()

	key, err := GenerateMasterKey()
	require.NoError(t, err)
	encoded, err := EncodePublicKeyPEM(PublicKey(key))
	require.NoError(t, err)
	return PublicKey(key), encoded
}

func TestParsePublicKeys(t *testing.T) {
	t.Parallel()

	first, firstPEM := platformKeyPEM(t)
	second, secondPEM := platformKeyPEM(t)

	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecdsaDER, err := x509.MarshalPKIXPublicKey(&ecdsaKey.PublicKey)
	require.NoError(t, err)
	private, err := GenerateMasterKey()
	require.NoError(t, err)
	privatePEM, err := EncodePrivateKeyPEM(private)
	require.NoError(t, err)

	cases := map[string]struct {
		data     []byte
		expected int
		wantErr  string
	}{
		"empty file":              {data: nil},
		"whitespace only":         {data: []byte("\n  \n")},
		"one key":                 {data: firstPEM, expected: 1},
		"two keys with a comment": {data: append(append([]byte("# 2026 key\n"), firstPEM...), secondPEM...), expected: 2},
		"the same key twice":      {data: append(append([]byte{}, firstPEM...), firstPEM...), expected: 1},
		"text without a block":    {data: []byte("not a key"), wantErr: "no PEM block found"},
		"private key":             {data: privatePEM, wantErr: `PEM block of type "PRIVATE KEY"`},
		"key of another algorithm": {
			data:    pem.EncodeToMemory(&pem.Block{Type: pemPublicKey, Bytes: ecdsaDER}),
			wantErr: "expected an Ed25519 key",
		},
		"block that is no key": {
			data:    pem.EncodeToMemory(&pem.Block{Type: pemPublicKey, Bytes: []byte("garbage")}),
			wantErr: "parsing public key",
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			keys, err := ParsePublicKeys(cas.data)
			if cas.wantErr != "" {
				require.ErrorContains(t, err, cas.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Len(t, keys, cas.expected)
		})
	}

	t.Run("order of the file does not matter", func(t *testing.T) {
		t.Parallel()

		forward, err := ParsePublicKeys(append(append([]byte{}, firstPEM...), secondPEM...))
		require.NoError(t, err)
		backward, err := ParsePublicKeys(append(append([]byte{}, secondPEM...), firstPEM...))
		require.NoError(t, err)
		assert.Equal(t, forward, backward)
		assert.ElementsMatch(t, []ed25519.PublicKey{first, second}, forward)
	})
}

func TestLoadPlatformKeys(t *testing.T) {
	t.Parallel()

	write := func(t *testing.T, data []byte) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "platform-keys.pem")
		require.NoError(t, os.WriteFile(path, data, 0o600))
		return path
	}

	t.Run("no path means no keys", func(t *testing.T) {
		t.Parallel()
		keys, err := LoadPlatformKeys("")
		require.NoError(t, err)
		assert.Empty(t, keys)
	})

	t.Run("a missing file is an error", func(t *testing.T) {
		t.Parallel()
		_, err := LoadPlatformKeys(filepath.Join(t.TempDir(), "missing"))
		require.Error(t, err)
	})

	t.Run("a file with a key", func(t *testing.T) {
		t.Parallel()
		key, encoded := platformKeyPEM(t)
		keys, err := LoadPlatformKeys(write(t, encoded))
		require.NoError(t, err)
		assert.Equal(t, []ed25519.PublicKey{key}, keys)
	})

	t.Run("more keys than accepted", func(t *testing.T) {
		t.Parallel()
		var data bytes.Buffer
		for range MaxPlatformKeys + 1 {
			_, encoded := platformKeyPEM(t)
			data.Write(encoded)
		}
		_, err := LoadPlatformKeys(write(t, data.Bytes()))
		require.ErrorContains(t, err, "at most")
	})

	t.Run("a file that is too large", func(t *testing.T) {
		t.Parallel()
		_, err := LoadPlatformKeys(write(t, make([]byte, maxPlatformKeysFileSize+1)))
		require.ErrorContains(t, err, "bytes")
	})
}

func TestPlatformKeysDigest(t *testing.T) {
	t.Parallel()

	first, _ := platformKeyPEM(t)
	second, _ := platformKeyPEM(t)

	assert.Equal(t, PlatformKeysDigest(nil), PlatformKeysDigest([]ed25519.PublicKey{}))
	assert.Equal(t, PlatformKeysDigest([]ed25519.PublicKey{first, second}), PlatformKeysDigest([]ed25519.PublicKey{second, first, first}))
	assert.NotEqual(t, PlatformKeysDigest(nil), PlatformKeysDigest([]ed25519.PublicKey{first}))
	assert.NotEqual(t, PlatformKeysDigest([]ed25519.PublicKey{first}), PlatformKeysDigest([]ed25519.PublicKey{second}))
	assert.Len(t, PlatformKeysDigest(nil), 64)
}

func TestPrivateKeyPEM(t *testing.T) {
	t.Parallel()

	key, err := GenerateMasterKey()
	require.NoError(t, err)
	encoded, err := EncodePrivateKeyPEM(key)
	require.NoError(t, err)

	decoded, err := ParsePrivateKeyPEM(encoded)
	require.NoError(t, err)
	assert.Equal(t, key, decoded)

	public, err := EncodePublicKeyPEM(PublicKey(key))
	require.NoError(t, err)
	_, err = ParsePrivateKeyPEM(public)
	require.ErrorContains(t, err, `PEM block of type "PUBLIC KEY"`)
	_, err = ParsePrivateKeyPEM([]byte("nothing"))
	require.ErrorContains(t, err, "no PEM block found")
}
