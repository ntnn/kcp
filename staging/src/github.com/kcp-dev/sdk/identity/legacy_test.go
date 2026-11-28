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

	corev1 "k8s.io/api/core/v1"

	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
)

func TestDeriveLegacy(t *testing.T) {
	t.Parallel()

	derived, err := DeriveLegacy([]byte("legacy key"))
	require.NoError(t, err)
	again, err := DeriveLegacy([]byte("legacy key"))
	require.NoError(t, err)
	other, err := DeriveLegacy([]byte("other key"))
	require.NoError(t, err)

	assert.Equal(t, derived, again, "one key derives the same keys every time")
	assert.NotEqual(t, derived.Inception, derived.Next)
	assert.NotEqual(t, derived.Inception, derived.SharedMember)
	assert.NotEqual(t, derived.Next, derived.SharedMember)
	assert.NotEqual(t, derived.Inception, other.Inception)

	// The derivation is part of the format: changing it changes the log of every legacy identity.
	assert.Equal(t, "c1a8fc7579797176b33da912adb7153a37b6f02ccb72cb2f0f7a0835839a255e", KeyDigest(publicOf(derived.Inception)))
	assert.Equal(t, "e9a72d305d253204c5a269e754087e0f3d51e563db53447b57f63a9d10019e92", KeyDigest(publicOf(derived.Next)))
	assert.Equal(t, "a0a8a3151a5ba1f036f5b3e99ad40b9378eadc35ef271dce54b90554a91c08d1", KeyDigest(publicOf(derived.SharedMember)))

	_, err = DeriveLegacy(nil)
	require.Error(t, err)
}

// F18: every holder of one legacy secret starts the same log.
func TestLegacyInception(t *testing.T) {
	t.Parallel()

	secret := &corev1.Secret{Data: map[string][]byte{
		apisv1alpha1.SecretKeyAPIExportIdentity: []byte("legacy key"),
	}}
	key := secret.Data[apisv1alpha1.SecretKeyAPIExportIdentity]
	hash, err := IdentityHash(secret)
	require.NoError(t, err)

	inception, err := LegacyInception(key)
	require.NoError(t, err)
	again, err := LegacyInception(key)
	require.NoError(t, err)
	assert.Equal(t, digestOf(t, inception), digestOf(t, again), "two runs give one inception event")
	assert.Equal(t, inception, again)

	state, err := Verify(hash, Log{Events: []Event{inception}}, Platform{})
	require.NoError(t, err)
	assert.Equal(t, KindUnverified, state.Kind, "nothing ties a legacy hash to its log before certification")
	assert.Empty(t, state.Members)
	assert.NotEqual(t, hash, state.Head, "the hash of a legacy identity stays the hash of its key")

	t.Run("a holder of the secret proves membership with the derived shared member key", func(t *testing.T) {
		t.Parallel()
		derived, err := DeriveLegacy(key)
		require.NoError(t, err)

		proof, err := SignSharedMember(hash, holderRef("a"), derived.SharedMember)
		require.NoError(t, err)
		require.NoError(t, VerifyShared(state, holderRef("a"), proof))
		require.ErrorIs(t, VerifyShared(state, holderRef("b"), proof), ErrBadSignature)
	})

	t.Run("a holder of the secret rotates with the derived next key", func(t *testing.T) {
		t.Parallel()
		keys, err := ReadKeys(secret)
		require.NoError(t, err)
		private, found := keys.Committed(state.NextKeyDigests)
		require.True(t, found)

		rotate, err := Sign(Event{Rotate: &Rotate{
			Version:        FormatVersion,
			Algorithm:      AlgorithmEd25519SHA256,
			Sequence:       1,
			Previous:       state.Head,
			PublicKey:      publicOf(private),
			NextKeyDigests: keyDigests(7),
			Members:        []HolderReference{holderRef("a")},
		}}, private)
		require.NoError(t, err)

		rotated, err := Verify(hash, Log{Events: []Event{inception, rotate}}, Platform{})
		require.NoError(t, err)
		assert.Empty(t, rotated.SharedMemberKey, "a rotate event that does not carry the shared member key revokes it")
	})
}
