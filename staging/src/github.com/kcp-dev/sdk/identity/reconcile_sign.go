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
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"

	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
)

// sign lets a holder that has the current master key sign what its spec asks for:
// the transition to a successor, the replacement of its own key or a changed member list.
// At most one statement is signed per pass. A holder without the key signs nothing.
func (run *pass) sign() error {
	if status := run.holder.IdentityStatus(); status != nil {
		run.membersDigest = status.MembersDigest
	}
	key := run.currentKey()

	successor, problem := run.successorDue()
	if problem != "" {
		run.problems = append(run.problems, problem)
	}
	if successor != nil {
		return run.signTransition(key, successor.MasterKey, successor.Proof, successor.Generation, run.handoverMembers(*successor))
	}

	replace, problem := run.replacementDue()
	if problem != "" {
		run.problems = append(run.problems, problem)
	}
	if replace {
		generation, _ := run.nextGeneration()
		proof, err := SignNextMaster(run.next, run.hash, generation)
		if err != nil {
			return err
		}
		return run.signTransition(key, PublicKey(run.next), proof, generation, run.state.Members)
	}

	return run.signMembers(key)
}

// successorDue returns the successor when this holder is to sign the transition to it now.
// The string says why not, when spec.identity.successor cannot be carried out.
func (run *pass) successorDue() (*identityv1alpha1.Successor, string) {
	successor := run.spec.Successor
	if successor == nil {
		return nil, ""
	}
	next := ed25519.PublicKey(successor.MasterKey)
	if next.Equal(run.state.MasterKey) || run.wasNamedNext(next) {
		return nil, ""
	}

	const field = "spec.identity.successor: "
	switch {
	case !run.state.Valid():
		return nil, field + "the identity is not valid"
	case run.currentKey() == nil:
		return nil, field + "this holder does not have the current master key"
	case len(next) != ed25519.PublicKeySize:
		return nil, fmt.Sprintf(field+"masterKey has %d bytes, expected %d", len(next), ed25519.PublicKeySize)
	case next.Equal(run.state.Anchor):
		return nil, field + "masterKey was a master key of the identity before"
	case len(run.state.Chain) >= MaxChainLength:
		return nil, field + chainFull
	case successor.Generation <= run.state.Generation:
		return nil, fmt.Sprintf(field+"the offer is for generation %d and the identity is at %d, read the offer again in the workspace of the successor", successor.Generation, run.state.Generation)
	case !verifySignature(next, newNextMasterClaim(run.hash, successor.Generation), successor.Proof):
		return nil, field + "proof is not a signature of masterKey for this identity and generation"
	}
	if problem := membersProblem(run.handoverMembers(*successor)); problem != "" {
		return nil, field + problem
	}
	return successor, ""
}

// membersProblem says what is wrong with a member list, empty when nothing is.
func membersProblem(members []HolderReference) string {
	if err := checkMembers(members); err != nil {
		return err.Error()
	}
	return ""
}

const (
	// chainFull explains why no further transition is signed.
	chainFull = "the chain of the identity is full, only a recovery starts a new one"
	// generationExhausted explains why nothing more is signed below the current anchor.
	generationExhausted = "the generation of the identity cannot rise any more, only a recovery starts it again"
)

// nextGeneration returns the generation of the next statement of the identity.
// It returns false when the identity is at the highest generation there is;
// the generation returned is then that highest one.
func (run *pass) nextGeneration() (int64, bool) {
	if run.state.Generation == math.MaxInt64 {
		return math.MaxInt64, false
	}
	return run.state.Generation + 1, true
}

// wasNamedNext reports whether a transition of the identity named the key as next master key.
func (run *pass) wasNamedNext(key ed25519.PublicKey) bool {
	return slices.ContainsFunc(run.state.Chain, func(transition SignedStatement) bool {
		return transition.NextMasterKey.Equal(key)
	})
}

// handoverMembers returns the members of the transition to a successor.
// This holder stays a member until the successor removes it;
// the successor is named so that it serves before it published its possession proof.
func (run *pass) handoverMembers(successor identityv1alpha1.Successor) []HolderReference {
	members := slices.Clone(run.state.Members)
	for _, reference := range []HolderReference{run.reference, ReferenceFromAPI(successor.Reference)} {
		if !slices.Contains(members, reference) {
			members = append(members, reference)
		}
	}
	return members
}

// replacementDue reports whether this holder is to replace the master key by its next key now.
func (run *pass) replacementDue() (bool, string) {
	_, requested := run.holder.GetAnnotations()[identityv1alpha1.NewMasterKeyAnnotation]
	if !requested || run.next == nil || run.currentKey() == nil || !run.state.Valid() {
		return false, ""
	}
	if len(run.state.Chain) >= MaxChainLength {
		return false, identityv1alpha1.NewMasterKeyAnnotation + ": " + chainFull
	}
	if _, ok := run.nextGeneration(); !ok {
		return false, identityv1alpha1.NewMasterKeyAnnotation + ": " + generationExhausted
	}
	return true, ""
}

// signTransition signs the transition from the current master key to next and adopts it.
func (run *pass) signTransition(key ed25519.PrivateKey, next ed25519.PublicKey, proof []byte, generation int64, members []HolderReference) error {
	transition, err := SignStatement(key, Statement{
		Version:         FormatVersion,
		Algorithm:       Algorithm,
		IdentityHash:    run.hash,
		Generation:      generation,
		MasterKey:       PublicKey(key),
		Members:         members,
		NextMasterKey:   next,
		NextMasterProof: proof,
	})
	if err != nil {
		return err
	}
	run.adopt(transition)
	if !run.state.MasterKey.Equal(next) {
		return errors.New("signed transition did not take effect")
	}
	return nil
}

// signMembers signs a statement when spec.identity.members changed.
//
// A holder acts on a member list once and remembers its digest.
// Two holders with the master key and different lists would otherwise replace each other's statement forever,
// and a holder with an empty list would revoke the members another holder named.
func (run *pass) signMembers(key ed25519.PrivateKey) error {
	desired := ReferencesFromAPI(run.spec.Members)
	digest, err := membersDigest(desired)
	if err != nil {
		return err
	}
	if digest == run.membersDigest || (len(desired) == 0 && run.membersDigest == "") {
		return nil
	}
	if run.state.Valid() && slices.Equal(desired, run.state.Members) {
		run.membersDigest = digest
		return nil
	}

	const field = "spec.identity.members: "
	// A conflict is repaired by the next statement of the master key.
	if key == nil || (!run.state.Valid() && run.state.Invalid != ReasonStatementConflict) {
		run.problems = append(run.problems, field+"not in force, this holder cannot sign a statement with the current master key")
		return nil
	}
	if problem := membersProblem(desired); problem != "" {
		run.problems = append(run.problems, field+problem)
		return nil
	}
	generation, ok := run.nextGeneration()
	if !ok {
		run.problems = append(run.problems, field+generationExhausted)
		return nil
	}

	statement, err := SignStatement(key, Statement{
		Version:      FormatVersion,
		Algorithm:    Algorithm,
		IdentityHash: run.hash,
		Generation:   generation,
		MasterKey:    PublicKey(key),
		Members:      desired,
	})
	if err != nil {
		return err
	}
	run.adopt(statement)
	if run.state.Current == nil || !sameStatement(*run.state.Current, statement) {
		return errors.New("signed statement did not take effect")
	}
	run.membersDigest = digest
	return nil
}

// adopt merges a statement this holder signed into the state.
func (run *pass) adopt(statement SignedStatement) {
	run.records = append(run.records, Record{Evidence: []SignedStatement{statement}})
	run.state = Merge(run.hash, run.records, run.platformKeys)
}

// membersDigest returns the digest a holder remembers of a member list it acted on.
func membersDigest(members []HolderReference) (string, error) {
	encoded, err := json.Marshal(orEmpty(members))
	if err != nil {
		return "", fmt.Errorf("encoding members: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}
