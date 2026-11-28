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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"

	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
)

const (
	// SecretKeyPrefix starts the name of every secret entry that holds a private key.
	// The rest of the name is the digest of the public key, the value is the hex seed.
	SecretKeyPrefix = "identity-key."
	// SecretInception is the secret entry with the inception event of a native identity
	// as JSON. Every holder that references the secret starts the same log from it.
	SecretInception = "identity-inception"
	// SecretSharedMember is the secret entry with the hex seed of the shared member key.
	// A holder that has it serves the identity without being named, until the key is revoked.
	SecretSharedMember = "identity-shared-member-key"
)

// ErrMalformedKey is returned for a secret entry that does not hold the key its name says.
var ErrMalformedKey = errors.New("malformed identity key")

// Keys are the private keys of one holder, read from its secret.
type Keys struct {
	// legacy is the key of a legacy identity, the next key of its
	// inception event is derived from it.
	legacy []byte
	held   map[string]ed25519.PrivateKey
	// sharedMember is the shared member key of a native identity, nil without one.
	sharedMember ed25519.PrivateKey
	// inception is the inception event of a native identity, nil without one.
	inception *Event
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
		private, err := privateFromSeed(name, value)
		if err != nil {
			return Keys{}, err
		}
		if KeyDigest(publicOf(private)) != digest {
			return Keys{}, fmt.Errorf("%w: entry %s holds another key than its name says", ErrMalformedKey, name)
		}
		keys.held[digest] = private
	}

	if value, found := secret.Data[SecretSharedMember]; found {
		private, err := privateFromSeed(SecretSharedMember, value)
		if err != nil {
			return Keys{}, err
		}
		keys.sharedMember = private
	}
	if value, found := secret.Data[SecretInception]; found {
		var stored identityv1alpha1.Event
		if err := json.Unmarshal(value, &stored); err != nil || stored.Inception == nil {
			return Keys{}, fmt.Errorf("%w: entry %s is no inception event", ErrMalformedKey, SecretInception)
		}
		event := eventFromAPI(stored)
		keys.inception = &event
	}
	return keys, nil
}

func privateFromSeed(name string, value []byte) (ed25519.PrivateKey, error) {
	seed, err := hex.DecodeString(strings.TrimSpace(string(value)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%w: entry %s is no hex seed of %d bytes", ErrMalformedKey, name, ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// Legacy tells whether the secret has the key of a legacy identity.
func (keys Keys) Legacy() bool {
	return len(keys.legacy) > 0
}

// Inception returns the inception event of the identity the secret belongs to:
// the stored one of a native identity, the derived one of a legacy identity.
func (keys Keys) Inception() (Event, bool) {
	if keys.Legacy() {
		event, err := LegacyInception(keys.legacy)
		return event, err == nil
	}
	if keys.inception == nil {
		return Event{}, false
	}
	return *keys.inception, true
}

// SharedMember returns the shared member key of the identity the secret belongs to:
// the stored one of a native identity, the derived one of a legacy identity.
func (keys Keys) SharedMember() (ed25519.PrivateKey, bool) {
	if keys.Legacy() {
		derived, err := DeriveLegacy(keys.legacy)
		return derived.SharedMember, err == nil
	}
	return keys.sharedMember, keys.sharedMember != nil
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

// generateKey returns a new private key from random.
func generateKey(random io.Reader) (ed25519.PrivateKey, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := io.ReadFull(random, seed); err != nil {
		return nil, fmt.Errorf("generating key: %w", err)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// AddKey generates a private key from random, stores it in secret
// and returns the digest of its public key.
func AddKey(secret *corev1.Secret, random io.Reader) (string, error) {
	key, err := generateKey(random)
	if err != nil {
		return "", err
	}
	digest := KeyDigest(publicOf(key))

	if secret.Data == nil {
		secret.Data = map[string][]byte{}
	}
	secret.Data[SecretKeyPrefix+digest] = []byte(hex.EncodeToString(key.Seed()))
	return digest, nil
}

// AddSharedMemberKey generates the shared member key of a native identity from random,
// stores it in secret and returns its public key.
func AddSharedMemberKey(secret *corev1.Secret, random io.Reader) (ed25519.PublicKey, error) {
	key, err := generateKey(random)
	if err != nil {
		return nil, err
	}
	if secret.Data == nil {
		secret.Data = map[string][]byte{}
	}
	secret.Data[SecretSharedMember] = []byte(hex.EncodeToString(key.Seed()))
	return publicOf(key), nil
}

// SetInception stores the inception event of a native identity in secret.
func SetInception(secret *corev1.Secret, event Event) error {
	if event.Inception == nil {
		return fmt.Errorf("%w: event is no inception event", ErrMalformedEvent)
	}
	encoded, err := json.Marshal(eventToAPI(event))
	if err != nil {
		return fmt.Errorf("encoding inception event: %w", err)
	}
	if secret.Data == nil {
		secret.Data = map[string][]byte{}
	}
	secret.Data[SecretInception] = encoded
	return nil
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
