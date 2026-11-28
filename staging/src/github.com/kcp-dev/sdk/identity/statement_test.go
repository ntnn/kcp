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

// testKey returns a fixed key pair per seed byte, so golden values stay stable.
func testKey(tb testing.TB, seed byte) (ed25519.PublicKey, ed25519.PrivateKey) {
	tb.Helper()

	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	public, ok := private.Public().(ed25519.PublicKey)
	require.True(tb, ok, "an ed25519 private key has an ed25519 public key")
	return public, private
}

func testHolder(cluster, name string) HolderReference {
	return HolderReference{
		Group:    "apis.kcp.io",
		Resource: "apiexports",
		Cluster:  cluster,
		Name:     name,
	}
}

func TestStatement_Digest(t *testing.T) {
	t.Parallel()

	master, _ := testKey(t, 1)
	next, _ := testKey(t, 2)

	base := Statement{
		Version:      FormatVersion,
		Algorithm:    Algorithm,
		IdentityHash: "abc",
		Generation:   1,
		MasterKey:    master,
	}
	withMembers := func(members []HolderReference) Statement {
		statement := base
		statement.Members = members
		return statement
	}
	transition := withMembers([]HolderReference{testHolder("cluster-a", "export")})
	transition.NextMasterKey = next
	transition.NextMasterProof = []byte("proof")

	cases := map[string]struct {
		expected  string
		statement Statement
	}{
		"nil member list": {
			"154d5cba696b7a16048ad1380ffc2cc1f02d7e040c06fcd5712767b1a9bbc9ca",
			withMembers(nil),
		},
		"empty member list equals the nil one": {
			"154d5cba696b7a16048ad1380ffc2cc1f02d7e040c06fcd5712767b1a9bbc9ca",
			withMembers([]HolderReference{}),
		},
		"one member": {
			"2752d78a4ea3a9ea8f895d22fa714f5fb063d8ad89b8eafd9765c83cc0b83bbd",
			withMembers([]HolderReference{testHolder("cluster-a", "export")}),
		},
		"name with characters json escapes for html": {
			"08ac7b140ddadced292a9f5f720c3d707fd751dc29cfe7210b8f927ec24eee65",
			withMembers([]HolderReference{testHolder("cluster-a", "<a>&<b>")}),
		},
		"transition": {
			"906ba663c0b7b8e49847a5e99ab8b45b26c59e4b6778359630e06bc6775d381a",
			transition,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			got, err := cas.statement.Digest()
			require.NoError(t, err)
			assert.Equal(t, cas.expected, got, "the digest of fixed input must never change")
		})
	}
}

func TestStatement_Digest_ignoresSignature(t *testing.T) {
	t.Parallel()

	master, masterPrivate := testKey(t, 1)
	_, otherPrivate := testKey(t, 2)
	statement := Statement{
		Version:      FormatVersion,
		Algorithm:    Algorithm,
		IdentityHash: "abc",
		Generation:   1,
		MasterKey:    master,
	}

	first, err := SignStatement(masterPrivate, statement)
	require.NoError(t, err)
	second, err := SignStatement(otherPrivate, statement)
	require.NoError(t, err)
	require.NotEqual(t, first.Signature, second.Signature)

	firstDigest, err := first.Digest()
	require.NoError(t, err)
	secondDigest, err := second.Digest()
	require.NoError(t, err)
	assert.Equal(t, firstDigest, secondDigest, "the digest covers the signed bytes, not the signature")
}

func TestSignedBytes(t *testing.T) {
	t.Parallel()

	master, _ := testKey(t, 1)

	cases := map[string]struct {
		expected string
		value    signable
	}{
		"statement": {
			"kcp.io/identity/statement\n" +
				`{"version":1,"algorithm":"ed25519-sha256","identityHash":"abc","generation":3,` +
				`"masterKey":"iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=",` +
				`"members":[{"group":"apis.kcp.io","resource":"apiexports","cluster":"cluster-a","name":"<a>&<b>"}],` +
				`"nextMasterKey":"","nextMasterProof":""}` + "\n",
			Statement{
				Version:      FormatVersion,
				Algorithm:    Algorithm,
				IdentityHash: "abc",
				Generation:   3,
				MasterKey:    master,
				Members:      []HolderReference{testHolder("cluster-a", "<a>&<b>")},
			},
		},
		"next master claim": {
			"kcp.io/identity/next-master\n" +
				`{"version":1,"algorithm":"ed25519-sha256","identityHash":"abc","generation":3}` + "\n",
			newNextMasterClaim("abc", 3),
		},
		"possession claim": {
			"kcp.io/identity/possession\n" +
				`{"version":1,"algorithm":"ed25519-sha256","identityHash":"abc",` +
				`"holder":{"group":"apis.kcp.io","resource":"apiexports","cluster":"cluster-a","name":"export"}}` + "\n",
			newPossessionClaim("abc", testHolder("cluster-a", "export")),
		},
		"certification without its signature": {
			"kcp.io/identity/certification\n" +
				`{"version":1,"algorithm":"ed25519-sha256","identityHash":"abc",` +
				`"anchor":"iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w="}` + "\n",
			Certification{
				Version:      FormatVersion,
				Algorithm:    Algorithm,
				IdentityHash: "abc",
				Anchor:       master,
				Signature:    []byte("signature"),
			},
		},
		"recovery without its signature and with a nil member list": {
			"kcp.io/identity/recovery\n" +
				`{"version":1,"algorithm":"ed25519-sha256","identityHash":"abc","counter":2,` +
				`"masterKey":"iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=","members":[]}` + "\n",
			Recovery{
				Version:      FormatVersion,
				Algorithm:    Algorithm,
				IdentityHash: "abc",
				Counter:      2,
				MasterKey:    master,
				Signature:    []byte("signature"),
			},
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			got, err := signedBytes(cas.value)
			require.NoError(t, err)
			assert.Equal(t, cas.expected, string(got))
		})
	}
}

// A signature must be bound to its type:
// the claims below have the same fields and differ only by the domain prefix.
func TestVerifySignature(t *testing.T) {
	t.Parallel()

	master, masterPrivate := testKey(t, 1)
	other, _ := testKey(t, 2)

	claim := newNextMasterClaim("abc", 1)
	signature, err := sign(masterPrivate, claim)
	require.NoError(t, err)

	cases := map[string]struct {
		expected  bool
		key       ed25519.PublicKey
		value     signable
		signature []byte
	}{
		"signed value":            {true, master, claim, signature},
		"other key":               {false, other, claim, signature},
		"other generation":        {false, master, newNextMasterClaim("abc", 2), signature},
		"other identity":          {false, master, newNextMasterClaim("abd", 1), signature},
		"same fields, other type": {false, master, sameFieldsOtherDomain(claim), signature},
		"truncated key":           {false, master[:16], claim, signature},
		"nil key":                 {false, nil, claim, signature},
		"nil signature":           {false, master, claim, nil},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, cas.expected, verifySignature(cas.key, cas.value, cas.signature))
		})
	}
}

// sameFieldsOtherDomain encodes to the same JSON as a next master claim behind another prefix.
type sameFieldsOtherDomain nextMasterClaim

func (c sameFieldsOtherDomain) domain() string {
	return domainPossession
}

func (c sameFieldsOtherDomain) payload() any {
	return nextMasterClaim(c)
}

func TestSign(t *testing.T) {
	t.Parallel()

	_, err := sign(ed25519.PrivateKey("short"), newNextMasterClaim("abc", 1))
	require.Error(t, err, "a key of the wrong size must be refused instead of panicking")
}
