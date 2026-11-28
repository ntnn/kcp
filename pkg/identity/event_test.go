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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testKey returns a fixed key pair per seed byte.
func testKey(seed byte) (ed25519.PublicKey, ed25519.PrivateKey) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	public, _ := private.Public().(ed25519.PublicKey)
	return public, private
}

func TestDigest(t *testing.T) {
	t.Parallel()

	inceptionKey, _ := testKey(1)
	nextKey, _ := testKey(2)
	sharedKey, _ := testKey(3)
	holder := HolderReference{
		Group:    "apis.kcp.io",
		Resource: "apiexports",
		Cluster:  "abc123",
		Name:     "widgets",
	}

	cases := map[string]struct {
		event    Event
		expected string
	}{
		"inception": {
			event: Event{Inception: &Inception{
				Version:         FormatVersion,
				Algorithm:       AlgorithmEd25519SHA256,
				PublicKey:       inceptionKey,
				NextKeyDigests:  []string{KeyDigest(nextKey)},
				Members:         []HolderReference{holder},
				SharedMemberKey: sharedKey,
			}},
			expected: "cacc9781fcfbcf06246fee914df7e0169b93bf003125f4714e4cfd24b9f10986",
		},
		"inception with an empty member list": {
			event: Event{Inception: &Inception{
				Version:        FormatVersion,
				Algorithm:      AlgorithmEd25519SHA256,
				PublicKey:      inceptionKey,
				NextKeyDigests: []string{KeyDigest(nextKey)},
				Members:        []HolderReference{},
			}},
			expected: "7a1dd6999f417957321ee0239c54756426cbd183c1b006f9de3c4a75e8422dd7",
		},
		"inception with a nil member list equals the empty one": {
			event: Event{Inception: &Inception{
				Version:        FormatVersion,
				Algorithm:      AlgorithmEd25519SHA256,
				PublicKey:      inceptionKey,
				NextKeyDigests: []string{KeyDigest(nextKey)},
			}},
			expected: "7a1dd6999f417957321ee0239c54756426cbd183c1b006f9de3c4a75e8422dd7",
		},
		"rotate": {
			event: Event{Rotate: &Rotate{
				Version:        FormatVersion,
				Algorithm:      AlgorithmEd25519SHA256,
				Sequence:       1,
				Previous:       "00",
				PublicKey:      nextKey,
				NextKeyDigests: []string{KeyDigest(inceptionKey)},
				Members:        []HolderReference{holder},
				Seals: []Seal{{
					Type:         SealRecovery,
					IdentityHash: "11",
					Sequence:     4,
					Digest:       "22",
				}},
			}},
			expected: "3244b704e74ad3730d90507f465229ed9f674ace63e14f45d2e657ee6266fc7c",
		},
		"rotate with characters HTML escaping would change": {
			event: Event{Rotate: &Rotate{
				Version:        FormatVersion,
				Algorithm:      AlgorithmEd25519SHA256,
				Sequence:       1,
				Previous:       "00",
				PublicKey:      nextKey,
				NextKeyDigests: []string{KeyDigest(inceptionKey)},
				Members: []HolderReference{{
					Group:    "<a>&</a>",
					Resource: "apiexports",
					Cluster:  "abc123",
					Name:     "widgets",
				}},
			}},
			expected: "27eba3ef45d94182c60f01463d6e4df3ea7b4e38944aba0a31f1f234a3866236",
		},
		"recovery": {
			event: Event{Recovery: &Recovery{
				Version:        FormatVersion,
				Algorithm:      AlgorithmEd25519SHA256,
				Sequence:       3,
				Previous:       "00",
				NextKeyDigests: []string{KeyDigest(nextKey)},
				Members:        []HolderReference{holder},
			}},
			expected: "ab9fd81989131558b5dc1a1578f3eda9cd6c2ad277d4ddc54535e35b649f859b",
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			digest, err := Digest(cas.event)
			require.NoError(t, err)
			assert.Equal(t, cas.expected, digest, "the digest of a fixed input must never change")
		})
	}
}

func TestDigest_malformed(t *testing.T) {
	t.Parallel()

	cases := map[string]Event{
		"no body":    {},
		"two bodies": {Inception: &Inception{}, Recovery: &Recovery{}},
	}

	for title, event := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			_, err := Digest(event)
			require.ErrorIs(t, err, ErrMalformedEvent)
		})
	}
}

func TestEvent_signedBytes(t *testing.T) {
	t.Parallel()

	nextKey, _ := testKey(2)
	event := Event{Rotate: &Rotate{
		Version:        FormatVersion,
		Algorithm:      AlgorithmEd25519SHA256,
		Sequence:       1,
		Previous:       "00",
		PublicKey:      nextKey,
		NextKeyDigests: []string{"33"},
		Members: []HolderReference{{
			Group:    "<a>&</a>",
			Resource: "apiexports",
			Cluster:  "abc123",
			Name:     "widgets",
		}},
	}}

	signed, err := event.signedBytes()
	require.NoError(t, err)

	expected := `kcp.io/identity/v1/rotate
{"version":1,"algorithm":"ed25519-sha256","sequence":1,"previous":"00","publicKey":"gTl3Dqh9F19Wo1Rmw0x+zMuNipG07jeiXfYPW4/Js5Q=","nextKeyDigests":["33"],"members":[{"group":"<a>&</a>","resource":"apiexports","cluster":"abc123","name":"widgets"}],"sharedMemberKey":"","seals":[]}`
	assert.Equal(t, expected, string(signed), "signed bytes are the domain, a newline and the JSON of the body")
}

func TestSign(t *testing.T) {
	t.Parallel()

	public, private := testKey(1)
	other, _ := testKey(2)
	event := Event{Inception: &Inception{
		Version:        FormatVersion,
		Algorithm:      AlgorithmEd25519SHA256,
		PublicKey:      public,
		NextKeyDigests: []string{KeyDigest(other)},
	}}

	signed, err := Sign(event, private)
	require.NoError(t, err)

	t.Run("the signature verifies against the signing key", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, signed.verifySignature(public))
	})

	t.Run("the signature does not verify against another key", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, signed.verifySignature(other), ErrBadSignature)
	})

	t.Run("a key of the wrong size is refused", func(t *testing.T) {
		t.Parallel()
		require.ErrorIs(t, signed.verifySignature(public[:16]), ErrBadSignature)
	})

	t.Run("a changed body does not verify", func(t *testing.T) {
		t.Parallel()
		body := *signed.Inception
		body.NextKeyDigests = []string{KeyDigest(public)}
		changed := Event{
			Inception: &body,
			Signature: signed.Signature,
		}
		require.ErrorIs(t, changed.verifySignature(public), ErrBadSignature)
	})

	t.Run("the digest excludes the signature", func(t *testing.T) {
		t.Parallel()
		unsignedDigest, err := Digest(event)
		require.NoError(t, err)
		signedDigest, err := Digest(signed)
		require.NoError(t, err)
		assert.Equal(t, unsignedDigest, signedDigest)
	})

	t.Run("a private key of the wrong size is refused", func(t *testing.T) {
		t.Parallel()
		_, err := Sign(event, private[:16])
		require.Error(t, err)
	})
}

// A signature over one signed type must never verify as another type,
// even when the JSON bodies are byte-identical.
func TestEncode_domainSeparation(t *testing.T) {
	t.Parallel()

	public, private := testKey(1)
	body := Recovery{
		Version:        FormatVersion,
		Algorithm:      AlgorithmEd25519SHA256,
		NextKeyDigests: []string{},
		Members:        []HolderReference{},
	}

	domains := []string{domainInception, domainRotate, domainRecovery, domainSharedMember, domainKey}
	for _, signedAs := range domains {
		signed, err := encode(signedAs, body)
		require.NoError(t, err)
		signature := ed25519.Sign(private, signed)

		for _, verifiedAs := range domains {
			other, err := encode(verifiedAs, body)
			require.NoError(t, err)

			err = verify(public, other, signature)
			if signedAs == verifiedAs {
				require.NoError(t, err)
				continue
			}
			require.ErrorIs(t, err, ErrBadSignature, "signed as %s, verified as %s", signedAs, verifiedAs)
		}
	}
}

func TestSignSharedMember(t *testing.T) {
	t.Parallel()

	public, private := testKey(3)
	holder := HolderReference{
		Group:    "apis.kcp.io",
		Resource: "apiexports",
		Cluster:  "abc123",
		Name:     "widgets",
	}

	proof, err := SignSharedMember("11", holder, private)
	require.NoError(t, err)

	signed, err := encode(domainSharedMember, sharedMemberClaim{
		IdentityHash: "11",
		Holder:       holder,
	})
	require.NoError(t, err)
	require.NoError(t, verify(public, signed, proof.Signature))

	_, err = SignSharedMember("11", holder, private[:16])
	require.Error(t, err)
}

func TestKeyDigest(t *testing.T) {
	t.Parallel()

	public, _ := testKey(1)
	other, _ := testKey(2)

	assert.Equal(t, "34f0dfb4a7276a175c6842c59ee1e3f23c33a02589c380d2a4fe21a94c20943b", KeyDigest(public), "the digest of a fixed key must never change")
	assert.NotEqual(t, KeyDigest(public), KeyDigest(other))
	assert.NotEqual(t, hexDigest(public), KeyDigest(public), "a key digest is domain separated")
}
