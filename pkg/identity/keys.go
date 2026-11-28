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
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"

	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
)

const (
	// SecretKeyMaster is the entry of an identity secret with the master private key.
	SecretKeyMaster = "master-key"
	// SecretKeyNextMaster is the entry of an identity secret with a master private key
	// that is not current yet: the key of a successor, or the replacement on its way in.
	SecretKeyNextMaster = "next-master-key"

	// nativeAnchorPrefix precedes the anchor in the digest that is the hash of a native identity.
	// A legacy key that starts with it is refused,
	// so the public anchor cannot be turned into a legacy secret with the same hash.
	nativeAnchorPrefix = "kcp.io/identity/anchor\n"

	// legacyMasterKeyInfo is the HKDF info string for the first master key of a legacy identity.
	// Changing it changes the anchor of every legacy identity.
	legacyMasterKeyInfo = "kcp.io/identity/legacy-master-key/v1"
)

// ErrNoKey is returned when a secret has no entry for the key that was asked for.
var ErrNoKey = errors.New("no key in secret")

// GenerateMasterKey returns a new random master key.
func GenerateMasterKey() (ed25519.PrivateKey, error) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, fmt.Errorf("generating master key: %w", err)
	}
	return key, nil
}

// DeriveLegacyMasterKey returns the first master key of a legacy identity.
// Every holder of the same legacy key derives the same master key.
func DeriveLegacyMasterKey(legacyKey []byte) (ed25519.PrivateKey, error) {
	if len(legacyKey) == 0 {
		return nil, errors.New("legacy key is empty")
	}
	seed, err := hkdf.Key(sha256.New, legacyKey, nil, legacyMasterKeyInfo, ed25519.SeedSize)
	if err != nil {
		return nil, fmt.Errorf("deriving legacy master key: %w", err)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// LegacyMasterKey derives the first master key from the legacy entry of the secret.
// It returns ErrNoKey when the secret has no legacy entry.
func LegacyMasterKey(secret *corev1.Secret) (ed25519.PrivateKey, error) {
	legacyKey := secret.Data[apisv1alpha1.SecretKeyAPIExportIdentity]
	if len(legacyKey) == 0 {
		return nil, fmt.Errorf("reading data.%s: %w", apisv1alpha1.SecretKeyAPIExportIdentity, ErrNoKey)
	}
	return DeriveLegacyMasterKey(legacyKey)
}

// ReadKey returns the private key in the entry of the secret.
// It returns ErrNoKey when the entry is missing.
func ReadKey(secret *corev1.Secret, entry string) (ed25519.PrivateKey, error) {
	encoded := secret.Data[entry]
	if len(encoded) == 0 {
		return nil, fmt.Errorf("reading data.%s: %w", entry, ErrNoKey)
	}
	key, err := DecodePrivateKey(encoded)
	if err != nil {
		return nil, fmt.Errorf("reading data.%s: %w", entry, err)
	}
	return key, nil
}

// WriteKey stores the private key in the entry of the secret.
func WriteKey(secret *corev1.Secret, entry string, key ed25519.PrivateKey) {
	if secret.Data == nil {
		secret.Data = map[string][]byte{}
	}
	secret.Data[entry] = EncodePrivateKey(key)
}

// DeleteKey removes the entry of a superseded key from the secret.
// It reports whether the secret changed.
func DeleteKey(secret *corev1.Secret, entry string) bool {
	if _, found := secret.Data[entry]; !found {
		return false
	}
	delete(secret.Data, entry)
	return true
}

// PromoteNextKey makes the next master key the master key.
// The superseded master key is gone afterwards.
// It returns ErrNoKey when the secret has no next master key.
func PromoteNextKey(secret *corev1.Secret) error {
	next, found := secret.Data[SecretKeyNextMaster]
	if !found {
		return fmt.Errorf("reading data.%s: %w", SecretKeyNextMaster, ErrNoKey)
	}
	secret.Data[SecretKeyMaster] = next
	delete(secret.Data, SecretKeyNextMaster)
	return nil
}

// EncodePrivateKey returns the text form of a private key: the base64 of its seed.
func EncodePrivateKey(key ed25519.PrivateKey) []byte {
	seed := key.Seed()
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(seed)))
	base64.StdEncoding.Encode(encoded, seed)
	return encoded
}

// DecodePrivateKey reads the text form written by EncodePrivateKey.
func DecodePrivateKey(encoded []byte) (ed25519.PrivateKey, error) {
	seed := make([]byte, base64.StdEncoding.DecodedLen(len(encoded)))
	n, err := base64.StdEncoding.Decode(seed, encoded)
	if err != nil {
		return nil, fmt.Errorf("decoding private key: %w", err)
	}
	if n != ed25519.SeedSize {
		return nil, fmt.Errorf("private key seed has %d bytes, expected %d", n, ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(seed[:n]), nil
}

// PublicKey returns the public half of a private key.
func PublicKey(key ed25519.PrivateKey) ed25519.PublicKey {
	public, _ := key.Public().(ed25519.PublicKey)
	return public
}

// NativeHash returns the identity hash of a native identity with the anchor.
func NativeHash(anchor ed25519.PublicKey) string {
	hash := sha256.New()
	hash.Write([]byte(nativeAnchorPrefix))
	hash.Write(anchor)
	return hex.EncodeToString(hash.Sum(nil))
}
