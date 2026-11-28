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
	"errors"
	"fmt"
	"slices"
)

const (
	// MaxMembers is the highest number of holders a statement or a recovery may name.
	MaxMembers = 32
	// MaxChainLength is the highest number of master key transitions of an identity.
	// A recovery starts a new chain.
	MaxChainLength = 16
	// MaxEvidence is the number of statements kept to prove a fork or a conflict.
	MaxEvidence = 2
	// MaxGeneration is the highest generation of a statement and the highest counter of a recovery: 2^53 - 1.
	// A patch of a Kubernetes object passes numbers through a float64, which holds integers exactly up to it.
	// A higher number could be signed and never stored.
	MaxGeneration int64 = 1<<53 - 1
	// MaxReferenceFieldLength bounds every field of a holder reference,
	// the length of a DNS subdomain name.
	MaxReferenceFieldLength = 253
)

// AnchorStatus says why the anchor of an identity is believed.
type AnchorStatus string

const (
	// AnchorNative means the identity hash is the digest of the anchor.
	AnchorNative AnchorStatus = "Native"
	// AnchorCertified means a platform key certified the anchor of a legacy identity.
	AnchorCertified AnchorStatus = "Certified"
	// AnchorUnverified means the anchor of a legacy identity is only claimed by its holders.
	AnchorUnverified AnchorStatus = "Unverified"
	// AnchorRecovered means a platform recovery replaced the anchor.
	AnchorRecovered AnchorStatus = "Recovered"
)

// InvalidReason says why an identity is not served by anyone.
type InvalidReason string

const (
	// ReasonFork means one master key signed two transitions.
	ReasonFork InvalidReason = "Fork"
	// ReasonStatementConflict means the current master key signed two statements with one generation.
	ReasonStatementConflict InvalidReason = "StatementConflict"
	// ReasonAnchorConflict means holders of an uncertified legacy identity publish different anchors.
	ReasonAnchorConflict InvalidReason = "AnchorConflict"
	// ReasonCertificationConflict means two certifications name different anchors.
	ReasonCertificationConflict InvalidReason = "CertificationConflict"
	// ReasonRecoveryConflict means two different recoveries have the highest counter.
	ReasonRecoveryConflict InvalidReason = "RecoveryConflict"
)

// Record is what one holder publishes about an identity.
type Record struct {
	Anchor        ed25519.PublicKey
	Certification *Certification
	Recovery      *Recovery
	// Chain holds the transition statements in order.
	Chain []SignedStatement
	// Current is the statement in force, unless that is the last transition.
	Current *SignedStatement
	// Evidence holds the statements that prove a fork or a conflict.
	Evidence []SignedStatement
}

// State is the verified state of an identity.
type State struct {
	IdentityHash string
	// Anchor is the key the chain starts from: the first master key,
	// or the master key of the recovery.
	Anchor        ed25519.PublicKey
	AnchorStatus  AnchorStatus
	Certification *Certification
	Recovery      *Recovery
	Chain         []SignedStatement
	Current       *SignedStatement
	// MasterKey is the key at the end of the chain.
	MasterKey  ed25519.PublicKey
	Generation int64
	// Members are the holders named by the statement in force.
	Members []HolderReference
	// Invalid is empty unless nobody may serve the identity.
	Invalid  InvalidReason
	Evidence []SignedStatement
}

// Known reports whether any anchor or recovery was found for the identity.
func (s State) Known() bool {
	return len(s.Anchor) > 0 || s.Invalid != ""
}

// Valid reports whether the identity has a master key and may be served.
func (s State) Valid() bool {
	return len(s.MasterKey) > 0 && s.Invalid == ""
}

// Names reports whether the statement in force names the holder.
func (s State) Names(holder HolderReference) bool {
	return s.Valid() && slices.Contains(s.Members, holder)
}

// IsMember reports whether the holder may serve the identity:
// it is named by the statement in force, or its proof shows it has the master key.
func (s State) IsMember(holder HolderReference, proof *PossessionProof) bool {
	if s.Names(holder) {
		return true
	}
	return proof != nil && VerifyPossession(s, holder, *proof)
}

// VerifyPossession reports whether the proof was signed for the holder
// by the current master key of the identity.
func VerifyPossession(state State, holder HolderReference, proof PossessionProof) bool {
	if !state.Valid() {
		return false
	}
	return verifySignature(state.MasterKey, newPossessionClaim(state.IdentityHash, holder), proof.Signature)
}

// Verify checks everything one holder publishes and returns the state it describes.
// It returns an error when any part does not verify or is not part of that state.
// A fork or a conflict that is proven by the record is no error: the state says so.
func Verify(identityHash string, record Record, platformKeys []ed25519.PublicKey) (State, error) {
	if identityHash == "" {
		return State{}, errors.New("identity hash is empty")
	}
	if err := checkRoot(identityHash, record, platformKeys); err != nil {
		return State{}, err
	}
	if len(record.Chain) > MaxChainLength {
		return State{}, fmt.Errorf("chain has %d transitions, at most %d are allowed", len(record.Chain), MaxChainLength)
	}
	if len(record.Evidence) > MaxEvidence {
		return State{}, fmt.Errorf("evidence has %d statements, at most %d are allowed", len(record.Evidence), MaxEvidence)
	}
	for i, statement := range record.Chain {
		if err := checkStatement(identityHash, statement); err != nil {
			return State{}, fmt.Errorf("chain position %d: %w", i, err)
		}
		if !statement.IsTransition() {
			return State{}, fmt.Errorf("chain position %d: statement names no next master key", i)
		}
	}
	if record.Current != nil {
		if err := checkStatement(identityHash, *record.Current); err != nil {
			return State{}, fmt.Errorf("current statement: %w", err)
		}
		if record.Current.IsTransition() {
			return State{}, errors.New("current statement: a transition belongs to the chain")
		}
	}
	for i, statement := range record.Evidence {
		if err := checkStatement(identityHash, statement); err != nil {
			return State{}, fmt.Errorf("evidence %d: %w", i, err)
		}
	}

	state := Merge(identityHash, []Record{record}, platformKeys)
	if err := checkProjection(record, state); err != nil {
		return State{}, err
	}
	return state, nil
}

// checkRoot verifies recovery, certification and anchor of a record.
func checkRoot(identityHash string, record Record, platformKeys []ed25519.PublicKey) error {
	if record.Certification != nil {
		if err := checkCertification(identityHash, *record.Certification, platformKeys); err != nil {
			return fmt.Errorf("certification: %w", err)
		}
	}
	if record.Recovery != nil {
		if err := checkRecovery(identityHash, *record.Recovery, platformKeys); err != nil {
			return fmt.Errorf("recovery: %w", err)
		}
		if !bytes.Equal(record.Anchor, record.Recovery.MasterKey) {
			return errors.New("anchor is not the master key of the recovery")
		}
		return nil
	}
	if len(record.Anchor) != ed25519.PublicKeySize {
		return fmt.Errorf("anchor has %d bytes, expected %d", len(record.Anchor), ed25519.PublicKeySize)
	}
	if record.Certification != nil && !bytes.Equal(record.Anchor, record.Certification.Anchor) {
		return errors.New("certification names another anchor")
	}
	return nil
}

// checkProjection makes sure the record holds exactly what its state consists of,
// so nothing unverified hides between verified parts.
func checkProjection(record Record, state State) error {
	if len(record.Chain) != len(state.Chain) {
		return fmt.Errorf("chain has %d transitions, %d of them follow from the anchor", len(record.Chain), len(state.Chain))
	}
	for i := range record.Chain {
		if !sameStatement(record.Chain[i], state.Chain[i]) {
			return fmt.Errorf("chain position %d: transition is not signed by the master key in force", i)
		}
	}
	if record.Current != nil && (state.Current == nil || !sameStatement(*record.Current, *state.Current)) {
		return errors.New("current statement: not signed by the current master key or superseded")
	}
	for i, statement := range record.Evidence {
		if !slices.ContainsFunc(state.Evidence, func(kept SignedStatement) bool {
			return sameStatement(statement, kept)
		}) {
			return fmt.Errorf("evidence %d: statement proves no fork and no conflict", i)
		}
	}
	return nil
}

func sameStatement(a, b SignedStatement) bool {
	digestA, errA := a.Digest()
	digestB, errB := b.Digest()
	return errA == nil && errB == nil && digestA == digestB
}

// Merge returns the state that follows from everything the holders of one identity publish.
// Parts that do not verify are ignored.
// The result is the same for every order of the records and for duplicates.
func Merge(identityHash string, records []Record, platformKeys []ed25519.PublicKey) State {
	state := State{IdentityHash: identityHash}
	if !mergeRoot(&state, records, platformKeys) {
		return state
	}

	statements := poolStatements(identityHash, records)
	key := state.Anchor
	used := []ed25519.PublicKey{key}
	lastGeneration := int64(0)

	for len(state.Chain) < MaxChainLength {
		var transitions []SignedStatement
		for _, statement := range statements {
			if !statement.IsTransition() || !bytes.Equal(statement.MasterKey, key) || statement.Generation <= lastGeneration {
				continue
			}
			// A key that comes back would make its superseded statements count again.
			if containsKey(used, statement.NextMasterKey) {
				continue
			}
			transitions = append(transitions, statement)
		}
		if len(transitions) == 0 {
			break
		}
		if len(transitions) > 1 {
			state.MasterKey = key
			state.Generation = lastGeneration
			state.Invalid = ReasonFork
			state.Evidence = transitions[:MaxEvidence]
			return state
		}
		state.Chain = append(state.Chain, transitions[0])
		key = transitions[0].NextMasterKey
		used = append(used, key)
		lastGeneration = transitions[0].Generation
	}
	state.MasterKey = key
	state.Generation = lastGeneration

	highest := make([]SignedStatement, 0, MaxEvidence)
	for _, statement := range statements {
		if statement.IsTransition() || !bytes.Equal(statement.MasterKey, key) || statement.Generation <= lastGeneration {
			continue
		}
		switch {
		case len(highest) == 0 || statement.Generation > highest[0].Generation:
			highest = append(highest[:0], statement)
		case statement.Generation == highest[0].Generation:
			highest = append(highest, statement)
		}
	}
	switch {
	case len(highest) > 1:
		state.Generation = highest[0].Generation
		state.Invalid = ReasonStatementConflict
		state.Evidence = highest[:MaxEvidence]
	case len(highest) == 1:
		state.Current = &highest[0]
		state.Generation = highest[0].Generation
		state.Members = highest[0].Members
	case len(state.Chain) > 0:
		state.Members = state.Chain[len(state.Chain)-1].Members
	case state.Recovery != nil:
		state.Members = state.Recovery.Members
	}
	return state
}

// mergeRoot sets the anchor the chain starts from.
// It reports false when there is none or the candidates contradict each other.
func mergeRoot(state *State, records []Record, platformKeys []ed25519.PublicKey) bool {
	if recoveries := poolRecoveries(state.IdentityHash, records, platformKeys); len(recoveries) > 0 {
		highest := recoveries[len(recoveries)-1].Counter
		if len(recoveries) > 1 && recoveries[len(recoveries)-2].Counter == highest {
			state.Invalid = ReasonRecoveryConflict
			return false
		}
		state.Recovery = &recoveries[len(recoveries)-1]
		state.Anchor = state.Recovery.MasterKey
		state.AnchorStatus = AnchorRecovered
		return true
	}

	var anchors []ed25519.PublicKey
	for _, record := range records {
		if len(record.Anchor) != ed25519.PublicKeySize {
			continue
		}
		if NativeHash(record.Anchor) == state.IdentityHash {
			state.Anchor = record.Anchor
			state.AnchorStatus = AnchorNative
			return true
		}
		if !containsKey(anchors, record.Anchor) {
			anchors = append(anchors, record.Anchor)
		}
	}

	certifications := poolCertifications(state.IdentityHash, records, platformKeys)
	switch {
	case len(certifications) > 1:
		state.Invalid = ReasonCertificationConflict
		return false
	case len(certifications) == 1:
		state.Certification = &certifications[0]
		state.Anchor = certifications[0].Anchor
		state.AnchorStatus = AnchorCertified
		return true
	case len(anchors) > 1:
		state.Invalid = ReasonAnchorConflict
		return false
	case len(anchors) == 1:
		state.Anchor = anchors[0]
		state.AnchorStatus = AnchorUnverified
		return true
	default:
		return false
	}
}

// poolStatements returns every statement of the records that verifies on its own,
// once per content, ordered by digest.
func poolStatements(identityHash string, records []Record) []SignedStatement {
	var candidates []SignedStatement
	for _, record := range records {
		candidates = append(candidates, record.Chain...)
		if record.Current != nil {
			candidates = append(candidates, *record.Current)
		}
		candidates = append(candidates, record.Evidence...)
	}
	return pool(candidates,
		func(statement SignedStatement) bool { return checkStatement(identityHash, statement) == nil },
		func(statement SignedStatement) (string, error) { return statement.Digest() },
		func(a, b SignedStatement) int { return bytes.Compare(a.Signature, b.Signature) },
	)
}

// poolRecoveries returns the valid recoveries, once per content,
// ordered by counter, then digest.
func poolRecoveries(identityHash string, records []Record, platformKeys []ed25519.PublicKey) []Recovery {
	var candidates []Recovery
	for _, record := range records {
		if record.Recovery != nil {
			candidates = append(candidates, *record.Recovery)
		}
	}
	recoveries := pool(candidates,
		func(recovery Recovery) bool { return checkRecovery(identityHash, recovery, platformKeys) == nil },
		func(recovery Recovery) (string, error) { return recovery.Digest() },
		func(a, b Recovery) int { return bytes.Compare(a.Signature, b.Signature) },
	)
	slices.SortStableFunc(recoveries, func(a, b Recovery) int {
		switch {
		case a.Counter < b.Counter:
			return -1
		case a.Counter > b.Counter:
			return 1
		default:
			return 0
		}
	})
	return recoveries
}

// poolCertifications returns the valid certifications, once per content, ordered by digest.
func poolCertifications(identityHash string, records []Record, platformKeys []ed25519.PublicKey) []Certification {
	var candidates []Certification
	for _, record := range records {
		if record.Certification != nil {
			candidates = append(candidates, *record.Certification)
		}
	}
	return pool(candidates,
		func(certification Certification) bool {
			return checkCertification(identityHash, certification, platformKeys) == nil
		},
		func(certification Certification) (string, error) { return certification.Digest() },
		func(a, b Certification) int { return bytes.Compare(a.Signature, b.Signature) },
	)
}

// pool keeps the valid candidates, one per digest, ordered by digest.
// Of two valid candidates with one digest the lower by compare is kept,
// so the result does not depend on the order of the input.
func pool[T any](candidates []T, valid func(T) bool, digestOf func(T) (string, error), compare func(a, b T) int) []T {
	// Every holder of an identity stores the same statements:
	// grouping before verifying keeps the signature checks at one per statement.
	byDigest := map[string][]T{}
	for _, candidate := range candidates {
		digest, err := digestOf(candidate)
		if err != nil {
			continue
		}
		if slices.ContainsFunc(byDigest[digest], func(seen T) bool { return compare(seen, candidate) == 0 }) {
			continue
		}
		byDigest[digest] = append(byDigest[digest], candidate)
	}

	digests := make([]string, 0, len(byDigest))
	for digest := range byDigest {
		digests = append(digests, digest)
	}
	slices.Sort(digests)

	pooled := make([]T, 0, len(digests))
	for _, digest := range digests {
		slices.SortFunc(byDigest[digest], compare)
		for _, candidate := range byDigest[digest] {
			if valid(candidate) {
				pooled = append(pooled, candidate)
				break
			}
		}
	}
	return pooled
}

// checkStatement verifies a statement on its own:
// format, limits, the signature of the master key it names
// and, on a transition, the proof of the next master key.
func checkStatement(identityHash string, statement SignedStatement) error {
	if err := checkFormat(statement.Version, statement.Algorithm); err != nil {
		return err
	}
	if statement.IdentityHash != identityHash {
		return fmt.Errorf("statement is for identity %q", statement.IdentityHash)
	}
	if statement.Generation < 1 {
		return fmt.Errorf("generation %d is below 1", statement.Generation)
	}
	if statement.Generation > MaxGeneration {
		return fmt.Errorf("generation %d is above %d", statement.Generation, MaxGeneration)
	}
	if err := checkMembers(statement.Members); err != nil {
		return err
	}
	if !verifySignature(statement.MasterKey, statement.Statement, statement.Signature) {
		return errors.New("signature of the master key does not verify")
	}
	if !statement.IsTransition() {
		if len(statement.NextMasterProof) > 0 {
			return errors.New("next master proof without a next master key")
		}
		return nil
	}
	if statement.NextMasterKey.Equal(statement.MasterKey) {
		return errors.New("next master key is the master key")
	}
	claim := newNextMasterClaim(identityHash, statement.Generation)
	if !verifySignature(statement.NextMasterKey, claim, statement.NextMasterProof) {
		return errors.New("proof of the next master key does not verify")
	}
	return nil
}

func checkCertification(identityHash string, certification Certification, platformKeys []ed25519.PublicKey) error {
	if err := checkFormat(certification.Version, certification.Algorithm); err != nil {
		return err
	}
	if certification.IdentityHash != identityHash {
		return fmt.Errorf("certification is for identity %q", certification.IdentityHash)
	}
	if len(certification.Anchor) != ed25519.PublicKeySize {
		return fmt.Errorf("anchor has %d bytes, expected %d", len(certification.Anchor), ed25519.PublicKeySize)
	}
	if !signedByAny(platformKeys, certification, certification.Signature) {
		return errors.New("not signed by a platform key")
	}
	return nil
}

func checkRecovery(identityHash string, recovery Recovery, platformKeys []ed25519.PublicKey) error {
	if err := checkFormat(recovery.Version, recovery.Algorithm); err != nil {
		return err
	}
	if recovery.IdentityHash != identityHash {
		return fmt.Errorf("recovery is for identity %q", recovery.IdentityHash)
	}
	if recovery.Counter < 1 {
		return fmt.Errorf("counter %d is below 1", recovery.Counter)
	}
	if recovery.Counter > MaxGeneration {
		return fmt.Errorf("counter %d is above %d", recovery.Counter, MaxGeneration)
	}
	if len(recovery.MasterKey) != ed25519.PublicKeySize {
		return fmt.Errorf("master key has %d bytes, expected %d", len(recovery.MasterKey), ed25519.PublicKeySize)
	}
	if err := checkMembers(recovery.Members); err != nil {
		return err
	}
	if !signedByAny(platformKeys, recovery, recovery.Signature) {
		return errors.New("not signed by a platform key")
	}
	return nil
}

func checkFormat(version int32, algorithm string) error {
	if version != FormatVersion {
		return fmt.Errorf("unknown version %d", version)
	}
	if algorithm != Algorithm {
		return fmt.Errorf("unknown algorithm %q", algorithm)
	}
	return nil
}

func checkMembers(members []HolderReference) error {
	if len(members) > MaxMembers {
		return fmt.Errorf("%d members, at most %d are allowed", len(members), MaxMembers)
	}
	for i, member := range members {
		for _, field := range []string{member.Group, member.Resource, member.Cluster, member.Name} {
			if len(field) > MaxReferenceFieldLength {
				return fmt.Errorf("member %d: a field is longer than %d", i, MaxReferenceFieldLength)
			}
		}
		if member.Resource == "" || member.Cluster == "" || member.Name == "" {
			return fmt.Errorf("member %d: resource, cluster and name are required", i)
		}
		if slices.Contains(members[:i], member) {
			return fmt.Errorf("member %d is named twice", i)
		}
	}
	return nil
}

func containsKey(keys []ed25519.PublicKey, key ed25519.PublicKey) bool {
	return slices.ContainsFunc(keys, func(candidate ed25519.PublicKey) bool {
		return bytes.Equal(candidate, key)
	})
}

func signedByAny(keys []ed25519.PublicKey, value signable, signature []byte) bool {
	for _, key := range keys {
		if verifySignature(key, value, signature) {
			return true
		}
	}
	return false
}

// Record returns what a holder stores of the state.
func (s State) Record() Record {
	return Record{
		Anchor:        s.Anchor,
		Certification: s.Certification,
		Recovery:      s.Recovery,
		Chain:         s.Chain,
		Current:       s.Current,
		Evidence:      s.Evidence,
	}
}
