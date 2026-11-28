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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	// FormatVersion is the only event format version accepted.
	FormatVersion = 1
	// AlgorithmEd25519SHA256 names Ed25519 signatures with SHA-256 digests,
	// the only algorithm accepted.
	AlgorithmEd25519SHA256 = "ed25519-sha256"
)

// Domain separation prefixes, one per signed or digested type.
// A signature or digest over one type is never valid for another.
const (
	domainInception    = "kcp.io/identity/v1/inception"
	domainRotate       = "kcp.io/identity/v1/rotate"
	domainRecovery     = "kcp.io/identity/v1/recovery"
	domainSharedMember = "kcp.io/identity/v1/shared-member"
	domainKey          = "kcp.io/identity/v1/key"
)

var (
	// ErrMalformedEvent is returned for an event that does not hold exactly one body.
	ErrMalformedEvent = errors.New("event must hold exactly one of inception, rotate, recovery")
	// ErrBadSignature is returned when a signature does not verify.
	ErrBadSignature = errors.New("signature does not verify")
)

// HolderReference names an object that holds an identity.
type HolderReference struct {
	Group    string `json:"group"`
	Resource string `json:"resource"`
	Cluster  string `json:"cluster"`
	Name     string `json:"name"`
}

// SealType tells what a Seal in the platform log authorises.
type SealType string

const (
	// SealRecovery authorises a recovery event of an identity.
	SealRecovery SealType = "recovery"
	// SealCertification binds a legacy identity hash to its inception event.
	SealCertification SealType = "certification"
)

// Seal anchors the digest of an event of another log.
type Seal struct {
	Type         SealType `json:"type"`
	IdentityHash string   `json:"identityHash"`
	// Sequence is the position of the recovery event, zero for a certification.
	Sequence int64  `json:"sequence"`
	Digest   string `json:"digest"`
}

// Inception starts a log. It is signed by PublicKey.
type Inception struct {
	Version         int               `json:"version"`
	Algorithm       string            `json:"algorithm"`
	PublicKey       []byte            `json:"publicKey"`
	NextKeyDigests  []string          `json:"nextKeyDigests"`
	Members         []HolderReference `json:"members"`
	SharedMemberKey []byte            `json:"sharedMemberKey"`
}

// Rotate reveals PublicKey, whose digest the previous event committed to,
// and is signed by it.
type Rotate struct {
	Version         int               `json:"version"`
	Algorithm       string            `json:"algorithm"`
	Sequence        int64             `json:"sequence"`
	Previous        string            `json:"previous"`
	PublicKey       []byte            `json:"publicKey"`
	NextKeyDigests  []string          `json:"nextKeyDigests"`
	Members         []HolderReference `json:"members"`
	SharedMemberKey []byte            `json:"sharedMemberKey"`
	Seals           []Seal            `json:"seals"`
}

// Recovery replaces the event at Sequence and everything after it.
// It carries no signature, a seal in the platform log authorises it.
type Recovery struct {
	Version        int               `json:"version"`
	Algorithm      string            `json:"algorithm"`
	Sequence       int64             `json:"sequence"`
	Previous       string            `json:"previous"`
	NextKeyDigests []string          `json:"nextKeyDigests"`
	Members        []HolderReference `json:"members"`
}

// Event is one entry of a log. Exactly one body is set.
type Event struct {
	Inception *Inception `json:"inception,omitempty"`
	Rotate    *Rotate    `json:"rotate,omitempty"`
	Recovery  *Recovery  `json:"recovery,omitempty"`
	Signature []byte     `json:"signature,omitempty"`
}

// header is what every event body has in common.
type header struct {
	version         int
	algorithm       string
	sequence        int64
	previous        string
	publicKey       []byte
	nextKeyDigests  []string
	members         []HolderReference
	sharedMemberKey []byte
	seals           []Seal
}

func (event Event) header() (header, error) {
	set := 0
	for _, isSet := range []bool{event.Inception != nil, event.Rotate != nil, event.Recovery != nil} {
		if isSet {
			set++
		}
	}
	if set != 1 {
		return header{}, ErrMalformedEvent
	}

	switch {
	case event.Inception != nil:
		body := event.Inception
		return header{
			version:         body.Version,
			algorithm:       body.Algorithm,
			publicKey:       body.PublicKey,
			nextKeyDigests:  body.NextKeyDigests,
			members:         body.Members,
			sharedMemberKey: body.SharedMemberKey,
		}, nil
	case event.Rotate != nil:
		body := event.Rotate
		return header{
			version:         body.Version,
			algorithm:       body.Algorithm,
			sequence:        body.Sequence,
			previous:        body.Previous,
			publicKey:       body.PublicKey,
			nextKeyDigests:  body.NextKeyDigests,
			members:         body.Members,
			sharedMemberKey: body.SharedMemberKey,
			seals:           body.Seals,
		}, nil
	default:
		body := event.Recovery
		return header{
			version:        body.Version,
			algorithm:      body.Algorithm,
			sequence:       body.Sequence,
			previous:       body.Previous,
			nextKeyDigests: body.NextKeyDigests,
			members:        body.Members,
		}, nil
	}
}

// signedBytes returns the bytes a signature and a digest cover.
// The signature itself is excluded.
func (event Event) signedBytes() ([]byte, error) {
	if _, err := event.header(); err != nil {
		return nil, err
	}

	switch {
	case event.Inception != nil:
		body := *event.Inception
		body.PublicKey = nonNil(body.PublicKey)
		body.NextKeyDigests = nonNil(body.NextKeyDigests)
		body.Members = nonNil(body.Members)
		body.SharedMemberKey = nonNil(body.SharedMemberKey)
		return encode(domainInception, body)
	case event.Rotate != nil:
		body := *event.Rotate
		body.PublicKey = nonNil(body.PublicKey)
		body.NextKeyDigests = nonNil(body.NextKeyDigests)
		body.Members = nonNil(body.Members)
		body.SharedMemberKey = nonNil(body.SharedMemberKey)
		body.Seals = nonNil(body.Seals)
		return encode(domainRotate, body)
	default:
		body := *event.Recovery
		body.NextKeyDigests = nonNil(body.NextKeyDigests)
		body.Members = nonNil(body.Members)
		return encode(domainRecovery, body)
	}
}

// Digest returns the hex SHA-256 over the signed bytes of the event.
func Digest(event Event) (string, error) {
	signed, err := event.signedBytes()
	if err != nil {
		return "", fmt.Errorf("encoding event: %w", err)
	}
	return hexDigest(signed), nil
}

// Sign returns the event with a signature by key.
func Sign(event Event, key ed25519.PrivateKey) (Event, error) {
	if len(key) != ed25519.PrivateKeySize {
		return Event{}, errors.New("signing event: private key has the wrong size")
	}
	signed, err := event.signedBytes()
	if err != nil {
		return Event{}, fmt.Errorf("encoding event: %w", err)
	}
	event.Signature = ed25519.Sign(key, signed)
	return event, nil
}

// verifySignature checks the signature of the event against key.
func (event Event) verifySignature(key []byte) error {
	signed, err := event.signedBytes()
	if err != nil {
		return err
	}
	return verify(key, signed, event.Signature)
}

// KeyDigest returns the digest that commits to a public key before it is revealed.
func KeyDigest(key ed25519.PublicKey) string {
	return hexDigest(append([]byte(domainKey+"\n"), key...))
}

// SharedMemberProof shows that a holder has the shared member key of an identity.
type SharedMemberProof struct {
	Signature []byte `json:"signature"`
}

// sharedMemberClaim is what a SharedMemberProof signs.
type sharedMemberClaim struct {
	IdentityHash string          `json:"identityHash"`
	Holder       HolderReference `json:"holder"`
}

// SignSharedMember proves with the shared member key
// that holder is a member of the identity.
func SignSharedMember(identityHash string, holder HolderReference, key ed25519.PrivateKey) (SharedMemberProof, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SharedMemberProof{}, errors.New("signing shared member proof: private key has the wrong size")
	}
	signed, err := encode(domainSharedMember, sharedMemberClaim{
		IdentityHash: identityHash,
		Holder:       holder,
	})
	if err != nil {
		return SharedMemberProof{}, fmt.Errorf("encoding shared member claim: %w", err)
	}
	return SharedMemberProof{Signature: ed25519.Sign(key, signed)}, nil
}

// encode is the only encoder for signed and digested structs.
// v must be a struct of structs, strings, integers and non-nil slices:
// maps and floats have no canonical form, a nil slice encodes unlike an empty one.
func encode(domain string, v any) ([]byte, error) {
	buf := bytes.NewBufferString(domain + "\n")
	encoder := json.NewEncoder(buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(v); err != nil {
		return nil, fmt.Errorf("encoding %s: %w", domain, err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func verify(key, signed, signature []byte) error {
	if len(key) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: public key has the wrong size", ErrBadSignature)
	}
	if !ed25519.Verify(key, signed, signature) {
		return ErrBadSignature
	}
	return nil
}

func hexDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func nonNil[T any](slice []T) []T {
	if slice == nil {
		return []T{}
	}
	return slice
}
