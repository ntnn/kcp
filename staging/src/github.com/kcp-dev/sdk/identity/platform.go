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
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
)

const (
	// MaxPlatformKeys is the highest number of platform keys an instance accepts.
	// A certification or recovery is checked against every one of them.
	MaxPlatformKeys = 16

	// maxPlatformKeysFileSize bounds what is read of a platform key file.
	// A PEM block of an Ed25519 public key has 113 bytes; the rest is room for comments.
	maxPlatformKeysFileSize = 64 * 1024

	// pemPublicKey is the type of a PEM block with a PKIX public key.
	pemPublicKey = "PUBLIC KEY"
	// pemPrivateKey is the type of a PEM block with a PKCS #8 private key.
	pemPrivateKey = "PRIVATE KEY"

	// domainPlatformKeys separates the digest of a set of platform keys from other digests.
	domainPlatformKeys = "kcp.io/identity/platform-keys\n"
)

// ParsePublicKeys reads Ed25519 public keys from PEM blocks of type PUBLIC KEY.
// Text outside of the blocks is ignored. The keys are returned once each, ordered by their bytes.
func ParsePublicKeys(data []byte) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != pemPublicKey {
			return nil, fmt.Errorf("PEM block of type %q, expected %q", block.Type, pemPublicKey)
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing public key: %w", err)
		}
		key, ok := parsed.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("public key is a %T, expected an Ed25519 key", parsed)
		}
		keys = append(keys, key)
	}
	if len(bytes.TrimSpace(data)) > 0 && len(keys) == 0 {
		return nil, errors.New("no PEM block found")
	}
	slices.SortFunc(keys, func(a, b ed25519.PublicKey) int { return bytes.Compare(a, b) })
	return slices.CompactFunc(keys, func(a, b ed25519.PublicKey) bool { return bytes.Equal(a, b) }), nil
}

// LoadPlatformKeys reads the platform keys of an instance from a file, see ParsePublicKeys.
// An empty path means the instance has no platform key.
func LoadPlatformKeys(path string) ([]ed25519.PublicKey, error) {
	if path == "" {
		return nil, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("reading platform keys: %w", err)
	}
	if info.Size() > maxPlatformKeysFileSize {
		return nil, fmt.Errorf("platform key file %s has %d bytes, at most %d are read", path, info.Size(), maxPlatformKeysFileSize)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading platform keys: %w", err)
	}
	keys, err := ParsePublicKeys(data)
	if err != nil {
		return nil, fmt.Errorf("platform key file %s: %w", path, err)
	}
	if len(keys) > MaxPlatformKeys {
		return nil, fmt.Errorf("platform key file %s has %d keys, at most %d are accepted", path, len(keys), MaxPlatformKeys)
	}
	return keys, nil
}

// PlatformKeysDigest returns the hex SHA-256 of a set of platform keys.
// It does not depend on the order of the keys or on how their file is written.
func PlatformKeysDigest(keys []ed25519.PublicKey) string {
	sorted := slices.Clone(keys)
	slices.SortFunc(sorted, func(a, b ed25519.PublicKey) int { return bytes.Compare(a, b) })
	sorted = slices.CompactFunc(sorted, func(a, b ed25519.PublicKey) bool { return bytes.Equal(a, b) })

	digest := sha256.New()
	digest.Write([]byte(domainPlatformKeys))
	for _, key := range sorted {
		digest.Write(key)
	}
	return hex.EncodeToString(digest.Sum(nil))
}

// EncodePublicKeyPEM returns the public key as a PEM block of type PUBLIC KEY.
func EncodePublicKeyPEM(key ed25519.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, fmt.Errorf("encoding public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: pemPublicKey, Bytes: der}), nil
}

// EncodePrivateKeyPEM returns the private key as a PEM block of type PRIVATE KEY.
func EncodePrivateKeyPEM(key ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encoding private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: pemPrivateKey, Bytes: der}), nil
}

// ParsePrivateKeyPEM reads an Ed25519 private key from the first PEM block, which must be of type PRIVATE KEY.
func ParsePrivateKeyPEM(data []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	if block.Type != pemPrivateKey {
		return nil, fmt.Errorf("PEM block of type %q, expected %q", block.Type, pemPrivateKey)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing private key: %w", err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("private key is a %T, expected an Ed25519 key", parsed)
	}
	return key, nil
}
