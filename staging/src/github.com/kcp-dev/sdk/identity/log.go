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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
)

// Limits of the log of an identity. They bound the size of a holder's status.
const (
	// MaxEvents is the number of events a log may hold.
	MaxEvents = 128
	// MaxMembers is the number of holders an event may name.
	MaxMembers = 16
	// MaxNextKeyDigests is the number of keys an event may commit to.
	MaxNextKeyDigests = 4
	// MaxSeals is the number of seals an event of an identity may carry.
	// Only the platform log seals.
	MaxSeals = 0
)

// Limits of the platform log. It is read from a file, not from a status.
const (
	// MaxPlatformEvents is the number of events the platform log may hold.
	MaxPlatformEvents = 1 << 16
	// MaxPlatformSeals is the number of seals one platform event may carry.
	MaxPlatformSeals = 1 << 10
)

var (
	// ErrEmptyLog is returned for a log without events.
	ErrEmptyLog = errors.New("log has no events")
	// ErrLimit is returned for a log or event above a maximum.
	ErrLimit = errors.New("limit exceeded")
	// ErrUnknownVersion is returned for an event with a version other than FormatVersion.
	ErrUnknownVersion = errors.New("unknown event version")
	// ErrUnknownAlgorithm is returned for an event with an algorithm other than AlgorithmEd25519SHA256.
	ErrUnknownAlgorithm = errors.New("unknown event algorithm")
	// ErrInvalidEvent is returned for an event with a field that is not well formed.
	ErrInvalidEvent = errors.New("invalid event")
	// ErrBrokenChain is returned for an event that does not follow its predecessor.
	ErrBrokenChain = errors.New("event does not follow the previous event")
	// ErrNotCommitted is returned for a rotate event that reveals a key
	// the previous event did not commit to.
	ErrNotCommitted = errors.New("revealed key was not committed by the previous event")
	// ErrNoNextKey is returned for an event that commits to no next key.
	ErrNoNextKey = errors.New("event commits to no next key")
	// ErrNotSealed is returned for a recovery event without a seal in the platform log.
	ErrNotSealed = errors.New("recovery event is not sealed in the platform log")
	// ErrBadFork is returned for fork evidence that is not two valid competing events.
	ErrBadFork = errors.New("fork evidence is not a set of valid competing events")
	// ErrCertificationMismatch is returned for a legacy log
	// that starts at another inception event than the certified one.
	ErrCertificationMismatch = errors.New("platform log certifies another inception event")
	// ErrConflictingCertification is returned for a legacy hash
	// the platform log certifies for more than one inception event.
	ErrConflictingCertification = errors.New("platform log certifies more than one inception event")
	// ErrRecoveryMissing is returned for a log without the recovery event the platform
	// log sealed last for its identity. Such a log is from before that recovery.
	ErrRecoveryMissing = errors.New("log lacks the recovery the platform log sealed last")
	// ErrNoSharedMemberKey is returned when a shared member proof
	// is checked against an identity without a shared member key.
	ErrNoSharedMemberKey = errors.New("identity has no shared member key")
)

// Kind tells how the hash of an identity is tied to its log.
type Kind string

const (
	// KindNative is an identity whose hash is the digest of its inception event.
	KindNative Kind = "Native"
	// KindCertified is a legacy identity the platform log ties to its log.
	KindCertified Kind = "Certified"
	// KindUnverified is a legacy identity nothing ties to its log.
	KindUnverified Kind = "Unverified"
)

// Log is the chain of events of one identity.
type Log struct {
	Events []Event `json:"events"`
	// Fork holds competing events that follow the last of Events.
	// An identity with a fork is invalid.
	Fork []Event `json:"fork,omitempty"`
}

// State is what a verified log says about its identity.
type State struct {
	Hash string
	Kind Kind
	// Sequence is the position of the last event, -1 when the inception is forked.
	Sequence int64
	// Head is the digest of the last event.
	Head            string
	Members         []HolderReference
	SharedMemberKey []byte
	NextKeyDigests  []string
	// Fork is the evidence of competing events. The identity is invalid when set.
	Fork []Event
	// RecoverySeal is the position in the platform log of the seal
	// of the last recovery applied, zero without one.
	RecoverySeal int64

	// digests holds the digest of the event at each position.
	digests []string
}

// Valid tells whether the identity may be served.
func (state State) Valid() bool {
	return len(state.Fork) == 0
}

// Names tells whether the last event names holder as member.
func (state State) Names(holder HolderReference) bool {
	return slices.Contains(state.Members, holder)
}

// limits bounds one kind of log.
type limits struct {
	events         int
	members        int
	nextKeyDigests int
	seals          int
}

var (
	identityLimits = limits{
		events:         MaxEvents,
		members:        MaxMembers,
		nextKeyDigests: MaxNextKeyDigests,
		seals:          MaxSeals,
	}
	platformLimits = limits{
		events:         MaxPlatformEvents,
		members:        MaxMembers,
		nextKeyDigests: MaxNextKeyDigests,
		seals:          MaxPlatformSeals,
	}
)

// node is an event that verified against its predecessor.
type node struct {
	event  Event
	digest string
	header header
	// seal is the position of the seal of a recovery event, zero otherwise.
	seal int64
}

// Verify checks the log of the identity hash, every event against its predecessor,
// recovery events and the hash of a legacy identity against the platform log.
func Verify(hash string, log Log, platform Platform) (State, error) {
	chain, fork, err := verifyChain(log, identityLimits, func(recovery node) (int64, error) {
		seal, sealed := platform.recovery(hash, recovery.header.sequence, recovery.digest)
		if !sealed {
			return 0, ErrNotSealed
		}
		return seal, nil
	})
	if err != nil {
		return State{}, fmt.Errorf("verifying log of identity %s: %w", hash, err)
	}

	state := State{
		Hash:     hash,
		Sequence: int64(len(chain)) - 1,
		Fork:     fork,
	}
	inception := ""
	if len(chain) > 0 {
		head := chain[len(chain)-1]
		state.Head = head.digest
		state.Members = slices.Clone(head.header.members)
		state.SharedMemberKey = slices.Clone(head.header.sharedMemberKey)
		state.NextKeyDigests = slices.Clone(head.header.nextKeyDigests)
		inception = chain[0].digest
	}
	for _, link := range chain {
		state.digests = append(state.digests, link.digest)
		state.RecoverySeal = max(state.RecoverySeal, link.seal)
	}

	// The platform log orders recoveries. A log that stops at an older one, or at none,
	// is a replay of the state the last recovery replaced.
	// A certification sealed after a recovery is the later word of the platform.
	if sealed := platform.lastRecovery[hash]; sealed > state.RecoverySeal && sealed > platform.lastCertification(hash) {
		return State{}, fmt.Errorf("verifying log of identity %s: %w: seal %d, the log holds seal %d", hash, ErrRecoveryMissing, sealed, state.RecoverySeal)
	}

	state.Kind, err = kindOf(hash, inception, state.RecoverySeal, platform)
	if err != nil {
		return State{}, fmt.Errorf("verifying log of identity %s: %w", hash, err)
	}
	// The inception event of a native identity is the one its hash names,
	// no other inception event competes with it.
	for _, event := range fork {
		digest, err := Digest(event)
		if err != nil {
			return State{}, fmt.Errorf("verifying log of identity %s: %w", hash, err)
		}
		if len(chain) == 0 && digest == hash {
			return State{}, fmt.Errorf("verifying log of identity %s: %w: a native identity has one inception event", hash, ErrBadFork)
		}
	}
	return state, nil
}

// VerifyShared checks that proof was made for holder
// with the shared member key of the identity.
func VerifyShared(state State, holder HolderReference, proof SharedMemberProof) error {
	if len(state.SharedMemberKey) == 0 {
		return ErrNoSharedMemberKey
	}
	signed, err := encode(domainSharedMember, sharedMemberClaim{
		IdentityHash: state.Hash,
		Holder:       holder,
	})
	if err != nil {
		return fmt.Errorf("encoding shared member claim: %w", err)
	}
	return verify(state.SharedMemberKey, signed, proof.Signature)
}

// kindOf tells how hash is tied to the inception event with the digest inception,
// which is empty when the inception itself is forked.
func kindOf(hash, inception string, recoverySeal int64, platform Platform) (Kind, error) {
	certified := platform.certifications(hash)
	if inception != "" && hash == inception {
		return KindNative, nil
	}

	// A recovery sealed after every certification confirms the chain below it,
	// the inception event included.
	if recoverySeal > platform.lastCertification(hash) {
		return KindCertified, nil
	}

	switch {
	case len(certified) == 0:
		return KindUnverified, nil
	case len(certified) > 1:
		return "", ErrConflictingCertification
	case certified[0].digest != inception:
		return "", ErrCertificationMismatch
	default:
		return KindCertified, nil
	}
}

// verifyChain checks every event of log against its predecessor
// and the fork evidence against the last event.
// sealOf returns the position of the seal of a recovery event.
func verifyChain(log Log, lim limits, sealOf func(recovery node) (int64, error)) ([]node, []Event, error) {
	if len(log.Events) > lim.events {
		return nil, nil, fmt.Errorf("%w: %d events, maximum %d", ErrLimit, len(log.Events), lim.events)
	}
	if len(log.Events) == 0 && len(log.Fork) == 0 {
		return nil, nil, ErrEmptyLog
	}

	chain := make([]node, 0, len(log.Events))
	for position, event := range log.Events {
		link, err := verifyNext(chain, event, lim, sealOf)
		if err != nil {
			return nil, nil, fmt.Errorf("event %d: %w", position, err)
		}
		chain = append(chain, link)
	}

	if len(log.Fork) == 0 {
		return chain, nil, nil
	}
	if len(log.Fork) < 2 {
		return nil, nil, fmt.Errorf("%w: one event is no fork", ErrBadFork)
	}
	if len(log.Events) == lim.events {
		return nil, nil, fmt.Errorf("%w: fork above the maximum of %d events", ErrLimit, lim.events)
	}
	seen := map[string]bool{}
	for _, event := range log.Fork {
		link, err := verifyNext(chain, event, lim, sealOf)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrBadFork, err)
		}
		if seen[link.digest] {
			return nil, nil, fmt.Errorf("%w: event %s twice", ErrBadFork, link.digest)
		}
		seen[link.digest] = true
	}
	return chain, slices.Clone(log.Fork), nil
}

// verifyNext checks event as the successor of the last node of chain,
// or as inception event when chain is empty.
func verifyNext(chain []node, event Event, lim limits, sealOf func(recovery node) (int64, error)) (node, error) {
	head, err := event.header()
	if err != nil {
		return node{}, err
	}
	if err := checkHeader(head, lim); err != nil {
		return node{}, err
	}
	digest, err := Digest(event)
	if err != nil {
		return node{}, err
	}
	link := node{
		event:  event,
		digest: digest,
		header: head,
	}

	if len(chain) == 0 {
		if event.Inception == nil {
			return node{}, fmt.Errorf("%w: first event is no inception", ErrBrokenChain)
		}
		if err := event.verifySignature(head.publicKey); err != nil {
			return node{}, err
		}
		return link, nil
	}

	previous := chain[len(chain)-1]
	if event.Inception != nil {
		return node{}, fmt.Errorf("%w: inception after the first event", ErrBrokenChain)
	}
	if head.sequence != previous.header.sequence+1 {
		return node{}, fmt.Errorf("%w: sequence %d after %d", ErrBrokenChain, head.sequence, previous.header.sequence)
	}
	if head.previous != previous.digest {
		return node{}, fmt.Errorf("%w: previous digest %s, expected %s", ErrBrokenChain, head.previous, previous.digest)
	}

	if event.Recovery != nil {
		if len(event.Signature) != 0 {
			return node{}, fmt.Errorf("%w: a recovery event carries no signature", ErrInvalidEvent)
		}
		link.seal, err = sealOf(link)
		if err != nil {
			return node{}, err
		}
		return link, nil
	}

	if !slices.Contains(previous.header.nextKeyDigests, KeyDigest(head.publicKey)) {
		return node{}, ErrNotCommitted
	}
	if err := event.verifySignature(head.publicKey); err != nil {
		return node{}, err
	}
	return link, nil
}

// checkHeader checks what an event must satisfy regardless of its predecessor.
func checkHeader(head header, lim limits) error {
	if head.version != FormatVersion {
		return fmt.Errorf("%w: %d", ErrUnknownVersion, head.version)
	}
	if head.algorithm != AlgorithmEd25519SHA256 {
		return fmt.Errorf("%w: %q", ErrUnknownAlgorithm, head.algorithm)
	}

	if len(head.nextKeyDigests) == 0 {
		return ErrNoNextKey
	}
	if len(head.nextKeyDigests) > lim.nextKeyDigests {
		return fmt.Errorf("%w: %d next key digests, maximum %d", ErrLimit, len(head.nextKeyDigests), lim.nextKeyDigests)
	}
	if len(head.members) > lim.members {
		return fmt.Errorf("%w: %d members, maximum %d", ErrLimit, len(head.members), lim.members)
	}
	if len(head.seals) > lim.seals {
		return fmt.Errorf("%w: %d seals, maximum %d", ErrLimit, len(head.seals), lim.seals)
	}

	for position, digest := range head.nextKeyDigests {
		if !isDigest(digest) {
			return fmt.Errorf("%w: next key digest %q is no SHA-256 digest", ErrInvalidEvent, digest)
		}
		if slices.Contains(head.nextKeyDigests[:position], digest) {
			return fmt.Errorf("%w: next key digest %s twice", ErrInvalidEvent, digest)
		}
	}
	for position, member := range head.members {
		if member.Resource == "" || member.Cluster == "" || member.Name == "" {
			return fmt.Errorf("%w: member %d lacks resource, cluster or name", ErrInvalidEvent, position)
		}
		if slices.Contains(head.members[:position], member) {
			return fmt.Errorf("%w: member %d twice", ErrInvalidEvent, position)
		}
	}
	if len(head.sharedMemberKey) != 0 && len(head.sharedMemberKey) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: shared member key has the wrong size", ErrInvalidEvent)
	}
	for position, seal := range head.seals {
		if err := checkSeal(seal); err != nil {
			return fmt.Errorf("%w: seal %d: %w", ErrInvalidEvent, position, err)
		}
	}
	return nil
}

func checkSeal(seal Seal) error {
	if !isDigest(seal.IdentityHash) || !isDigest(seal.Digest) {
		return errors.New("identity hash or digest is no SHA-256 digest")
	}
	switch seal.Type {
	case SealRecovery:
		if seal.Sequence < 1 {
			return errors.New("a recovery replaces an event after the inception")
		}
	case SealCertification:
		if seal.Sequence != 0 {
			return errors.New("a certification names the inception event")
		}
	default:
		return fmt.Errorf("unknown type %q", seal.Type)
	}
	return nil
}

// isDigest tells whether s is a lower case hex SHA-256 digest.
func isDigest(s string) bool {
	if len(s) != hex.EncodedLen(sha256.Size) {
		return false
	}
	for _, char := range s {
		isHex := (char >= '0' && char <= '9') || (char >= 'a' && char <= 'f')
		if !isHex {
			return false
		}
	}
	return true
}
