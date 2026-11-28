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
	"fmt"
)

const (
	// FormatVersion is the only version of the signed formats that is produced and accepted.
	FormatVersion = 1
	// Algorithm names the only accepted pair of signature and digest: Ed25519 and SHA-256.
	Algorithm = "ed25519-sha256"
)

// Domain separation prefixes, one per signed type.
// Signed bytes are the prefix followed by the JSON encoding of the type,
// so a signature over one type never verifies as another.
const (
	domainStatement     = "kcp.io/identity/statement\n"
	domainNextMaster    = "kcp.io/identity/next-master\n"
	domainPossession    = "kcp.io/identity/possession\n"
	domainCertification = "kcp.io/identity/certification\n"
	domainRecovery      = "kcp.io/identity/recovery\n"
)

// HolderReference names an object that holds an identity by its location.
type HolderReference struct {
	Group    string `json:"group"`
	Resource string `json:"resource"`
	Cluster  string `json:"cluster"`
	Name     string `json:"name"`
}

// Statement is the content the current master key signs:
// the full list of holders that may serve the identity
// and, on a transition, the next master key.
type Statement struct {
	Version      int               `json:"version"`
	Algorithm    string            `json:"algorithm"`
	IdentityHash string            `json:"identityHash"`
	Generation   int64             `json:"generation"`
	MasterKey    ed25519.PublicKey `json:"masterKey"`
	Members      []HolderReference `json:"members"`
	// NextMasterKey and NextMasterProof are set on a transition only.
	NextMasterKey   ed25519.PublicKey `json:"nextMasterKey"`
	NextMasterProof []byte            `json:"nextMasterProof"`
}

// IsTransition reports whether the statement names a next master key.
func (s Statement) IsTransition() bool {
	return len(s.NextMasterKey) > 0
}

// Digest returns the hex SHA-256 of the signed bytes of the statement.
func (s Statement) Digest() (string, error) {
	return digest(s)
}

func (s Statement) domain() string {
	return domainStatement
}

func (s Statement) payload() any {
	s.MasterKey = orEmpty(s.MasterKey)
	s.Members = orEmpty(s.Members)
	s.NextMasterKey = orEmpty(s.NextMasterKey)
	s.NextMasterProof = orEmpty(s.NextMasterProof)
	return s
}

// SignedStatement is a statement with the signature of the master key it names.
type SignedStatement struct {
	Statement

	Signature []byte `json:"signature"`
}

// SignStatement signs the statement with the master key.
func SignStatement(key ed25519.PrivateKey, statement Statement) (SignedStatement, error) {
	signature, err := sign(key, statement)
	if err != nil {
		return SignedStatement{}, fmt.Errorf("signing statement: %w", err)
	}
	return SignedStatement{
		Statement: statement,
		Signature: signature,
	}, nil
}

// nextMasterClaim is what a next master key signs to accept a transition.
type nextMasterClaim struct {
	Version      int    `json:"version"`
	Algorithm    string `json:"algorithm"`
	IdentityHash string `json:"identityHash"`
	Generation   int64  `json:"generation"`
}

func (c nextMasterClaim) domain() string {
	return domainNextMaster
}

func (c nextMasterClaim) payload() any {
	return c
}

// SignNextMaster returns the proof of a next master key
// for the transition of the identity at the generation.
func SignNextMaster(key ed25519.PrivateKey, identityHash string, generation int64) ([]byte, error) {
	proof, err := sign(key, newNextMasterClaim(identityHash, generation))
	if err != nil {
		return nil, fmt.Errorf("signing next master proof: %w", err)
	}
	return proof, nil
}

func newNextMasterClaim(identityHash string, generation int64) nextMasterClaim {
	return nextMasterClaim{
		Version:      FormatVersion,
		Algorithm:    Algorithm,
		IdentityHash: identityHash,
		Generation:   generation,
	}
}

// PossessionProof is the signature of the current master key
// over the identity hash and the location of one holder.
type PossessionProof struct {
	Signature []byte `json:"signature"`
}

// possessionClaim is what the master key signs for a holder that has the key.
type possessionClaim struct {
	Version      int             `json:"version"`
	Algorithm    string          `json:"algorithm"`
	IdentityHash string          `json:"identityHash"`
	Holder       HolderReference `json:"holder"`
}

func (c possessionClaim) domain() string {
	return domainPossession
}

func (c possessionClaim) payload() any {
	return c
}

// SignPossession proves that the holder at the reference has the master key of the identity.
func SignPossession(key ed25519.PrivateKey, identityHash string, holder HolderReference) (PossessionProof, error) {
	signature, err := sign(key, newPossessionClaim(identityHash, holder))
	if err != nil {
		return PossessionProof{}, fmt.Errorf("signing possession proof: %w", err)
	}
	return PossessionProof{Signature: signature}, nil
}

func newPossessionClaim(identityHash string, holder HolderReference) possessionClaim {
	return possessionClaim{
		Version:      FormatVersion,
		Algorithm:    Algorithm,
		IdentityHash: identityHash,
		Holder:       holder,
	}
}

// Certification binds the hash of a legacy identity to its anchor.
// It is signed by a platform key.
type Certification struct {
	Version      int               `json:"version"`
	Algorithm    string            `json:"algorithm"`
	IdentityHash string            `json:"identityHash"`
	Anchor       ed25519.PublicKey `json:"anchor"`

	Signature []byte `json:"signature"`
}

// certificationContent is the signed part of a Certification.
type certificationContent struct {
	Version      int               `json:"version"`
	Algorithm    string            `json:"algorithm"`
	IdentityHash string            `json:"identityHash"`
	Anchor       ed25519.PublicKey `json:"anchor"`
}

// Digest returns the hex SHA-256 of the signed bytes of the certification.
func (c Certification) Digest() (string, error) {
	return digest(c)
}

func (c Certification) domain() string {
	return domainCertification
}

func (c Certification) payload() any {
	return certificationContent{
		Version:      c.Version,
		Algorithm:    c.Algorithm,
		IdentityHash: c.IdentityHash,
		Anchor:       orEmpty(c.Anchor),
	}
}

// SignCertification certifies the anchor of a legacy identity with a platform key.
func SignCertification(key ed25519.PrivateKey, identityHash string, anchor ed25519.PublicKey) (Certification, error) {
	certification := Certification{
		Version:      FormatVersion,
		Algorithm:    Algorithm,
		IdentityHash: identityHash,
		Anchor:       anchor,
	}
	signature, err := sign(key, certification)
	if err != nil {
		return Certification{}, fmt.Errorf("signing certification: %w", err)
	}
	certification.Signature = signature
	return certification, nil
}

// Recovery replaces the anchor of an identity:
// chain and statements start again below the master key it names.
// It is signed by a platform key.
type Recovery struct {
	Version      int               `json:"version"`
	Algorithm    string            `json:"algorithm"`
	IdentityHash string            `json:"identityHash"`
	Counter      int64             `json:"counter"`
	MasterKey    ed25519.PublicKey `json:"masterKey"`
	Members      []HolderReference `json:"members"`

	Signature []byte `json:"signature"`
}

// recoveryContent is the signed part of a Recovery.
type recoveryContent struct {
	Version      int               `json:"version"`
	Algorithm    string            `json:"algorithm"`
	IdentityHash string            `json:"identityHash"`
	Counter      int64             `json:"counter"`
	MasterKey    ed25519.PublicKey `json:"masterKey"`
	Members      []HolderReference `json:"members"`
}

// Digest returns the hex SHA-256 of the signed bytes of the recovery.
func (r Recovery) Digest() (string, error) {
	return digest(r)
}

func (r Recovery) domain() string {
	return domainRecovery
}

func (r Recovery) payload() any {
	return recoveryContent{
		Version:      r.Version,
		Algorithm:    r.Algorithm,
		IdentityHash: r.IdentityHash,
		Counter:      r.Counter,
		MasterKey:    orEmpty(r.MasterKey),
		Members:      orEmpty(r.Members),
	}
}

// SignRecovery signs a recovery of the identity with a platform key.
func SignRecovery(key ed25519.PrivateKey, identityHash string, counter int64, masterKey ed25519.PublicKey, members []HolderReference) (Recovery, error) {
	recovery := Recovery{
		Version:      FormatVersion,
		Algorithm:    Algorithm,
		IdentityHash: identityHash,
		Counter:      counter,
		MasterKey:    masterKey,
		Members:      members,
	}
	signature, err := sign(key, recovery)
	if err != nil {
		return Recovery{}, fmt.Errorf("signing recovery: %w", err)
	}
	recovery.Signature = signature
	return recovery, nil
}

// signable is a type with signed bytes.
type signable interface {
	// domain returns the domain separation prefix of the type.
	domain() string
	// payload returns the value to encode: structs only, no maps, no floats, no nil slices.
	payload() any
}

// signedBytes is the one encoder for every signed type.
func signedBytes(value signable) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(value.domain())

	encoder := json.NewEncoder(&buf)
	// Otherwise <, > and & would be signed as escapes that another encoder does not produce.
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value.payload()); err != nil {
		return nil, fmt.Errorf("encoding signed bytes: %w", err)
	}
	return buf.Bytes(), nil
}

func digest(value signable) (string, error) {
	message, err := signedBytes(value)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(message)
	return hex.EncodeToString(sum[:]), nil
}

func sign(key ed25519.PrivateKey, value signable) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("private key has %d bytes, expected %d", len(key), ed25519.PrivateKeySize)
	}
	message, err := signedBytes(value)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(key, message), nil
}

// verifySignature reports whether the signature of the key over the value is valid.
func verifySignature(key ed25519.PublicKey, value signable, signature []byte) bool {
	// ed25519.Verify panics on a key of another size.
	if len(key) != ed25519.PublicKeySize {
		return false
	}
	message, err := signedBytes(value)
	if err != nil {
		return false
	}
	return ed25519.Verify(key, message, signature)
}

// orEmpty keeps a nil slice from being encoded as null.
func orEmpty[S ~[]E, E any](slice S) S {
	if slice == nil {
		return S{}
	}
	return slice
}
