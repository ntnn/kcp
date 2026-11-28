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
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"

	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
)

// SecretKeyPrefix starts the name of every secret entry that holds a private key.
// The rest of the name is the digest of the public key, the value is the hex seed.
const SecretKeyPrefix = "identity-key."

// ErrMalformedKey is returned for a secret entry that does not hold the key its name says.
var ErrMalformedKey = errors.New("malformed identity key")

// Keys are the private keys of one holder, read from its secret.
type Keys struct {
	// legacy is the key of a legacy identity, the next key of its
	// inception event is derived from it.
	legacy []byte
	held   map[string]ed25519.PrivateKey
}

// ReadKeys returns the private keys in secret. A nil secret holds none.
func ReadKeys(secret *corev1.Secret) (Keys, error) {
	keys := Keys{held: map[string]ed25519.PrivateKey{}}
	if secret == nil {
		return keys, nil
	}
	keys.legacy = slices.Clone(secret.Data[apisv1alpha1.SecretKeyAPIExportIdentity])

	for name, value := range secret.Data {
		digest, isKey := strings.CutPrefix(name, SecretKeyPrefix)
		if !isKey {
			continue
		}
		seed, err := hex.DecodeString(strings.TrimSpace(string(value)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return Keys{}, fmt.Errorf("%w: entry %s is no hex seed of %d bytes", ErrMalformedKey, name, ed25519.SeedSize)
		}
		private := ed25519.NewKeyFromSeed(seed)
		if KeyDigest(publicOf(private)) != digest {
			return Keys{}, fmt.Errorf("%w: entry %s holds another key than its name says", ErrMalformedKey, name)
		}
		keys.held[digest] = private
	}
	return keys, nil
}

// Private returns the private key whose public key has the digest.
func (keys Keys) Private(digest string) (ed25519.PrivateKey, bool) {
	if private, held := keys.held[digest]; held {
		return private, true
	}
	if len(keys.legacy) == 0 {
		return nil, false
	}
	derived, err := DeriveLegacy(keys.legacy)
	if err != nil || KeyDigest(publicOf(derived.Next)) != digest {
		return nil, false
	}
	return derived.Next, true
}

// Committed returns the private key of the first of digests the holder has.
func (keys Keys) Committed(digests []string) (ed25519.PrivateKey, bool) {
	for _, digest := range digests {
		if private, held := keys.Private(digest); held {
			return private, true
		}
	}
	return nil, false
}

// Spare returns the digest of a key in the secret that no event of log committed to.
// Of several the lowest digest is returned.
func (keys Keys) Spare(log Log) (string, bool) {
	committed := committedBy(log.Events)
	spare := ""
	for digest := range keys.held {
		if committed[digest] {
			continue
		}
		if spare == "" || digest < spare {
			spare = digest
		}
	}
	return spare, spare != ""
}

// Retired returns the digests of the keys in the secret that an event
// before the last one committed to. Such a key was used, or passed over
// by the event that followed, and can only fork the log.
func (keys Keys) Retired(log Log) []string {
	if len(log.Events) == 0 {
		return nil
	}
	committed := committedBy(log.Events[:len(log.Events)-1])
	current := committedBy(log.Events[len(log.Events)-1:])

	var retired []string
	for digest := range keys.held {
		if committed[digest] && !current[digest] {
			retired = append(retired, digest)
		}
	}
	slices.Sort(retired)
	return retired
}

// AddKey generates a private key from random, stores it in secret
// and returns the digest of its public key.
func AddKey(secret *corev1.Secret, random io.Reader) (string, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := io.ReadFull(random, seed); err != nil {
		return "", fmt.Errorf("generating identity key: %w", err)
	}
	digest := KeyDigest(publicOf(ed25519.NewKeyFromSeed(seed)))

	if secret.Data == nil {
		secret.Data = map[string][]byte{}
	}
	secret.Data[SecretKeyPrefix+digest] = []byte(hex.EncodeToString(seed))
	return digest, nil
}

// DropKeys removes the keys with the digests from secret
// and tells whether it removed any.
func DropKeys(secret *corev1.Secret, digests []string) bool {
	dropped := false
	for _, digest := range digests {
		name := SecretKeyPrefix + digest
		if _, held := secret.Data[name]; held {
			delete(secret.Data, name)
			dropped = true
		}
	}
	return dropped
}

// committedBy returns the set of key digests the events commit to.
func committedBy(events []Event) map[string]bool {
	committed := map[string]bool{}
	for _, event := range events {
		head, err := event.header()
		if err != nil {
			continue
		}
		for _, digest := range head.nextKeyDigests {
			committed[digest] = true
		}
	}
	return committed
}

func publicOf(private ed25519.PrivateKey) ed25519.PublicKey {
	public, _ := private.Public().(ed25519.PublicKey)
	return public
}
