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
	"strings"

	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
)

// storeStatus writes what this holder publishes about the identity.
// Only what verified is written.
func (run *pass) storeStatus() error {
	status := &identityv1alpha1.HolderStatus{MembersDigest: run.membersDigest}
	StoreRecord(status, run.record())

	proof, err := run.possessionProof()
	if err != nil {
		return err
	}
	if proof != nil {
		status.PossessionProof = new(PossessionProofToAPI(*proof))
	}

	if run.next != nil && !PublicKey(run.next).Equal(run.state.MasterKey) {
		// At the highest generation the offer cannot become a transition any more. It still names the key for a recovery.
		generation, _ := run.nextGeneration()
		offer, err := SignNextMaster(run.next, run.hash, generation)
		if err != nil {
			return err
		}
		status.KeyOffer = &identityv1alpha1.KeyOffer{
			MasterKey:  PublicKey(run.next),
			Generation: generation,
			Proof:      offer,
		}
	}

	run.holder.SetIdentityStatus(status)
	return nil
}

// record returns the record this holder stores.
func (run *pass) record() Record {
	if len(run.state.Anchor) > 0 {
		return run.state.Record()
	}

	// Nothing follows from what the holders publish: they contradict each other, or nobody has an anchor.
	// The holder keeps what it stored and adds the certification and the recovery of its spec when they verify,
	// so that every shard sees the same contradiction.
	record := run.stored
	if anchor := run.ownAnchor(); anchor != nil {
		record.Anchor = anchor
	}
	intake := run.intake()
	if intake.Certification != nil && checkCertification(run.hash, *intake.Certification, run.platformKeys) == nil {
		record.Certification = intake.Certification
	}
	if intake.Recovery != nil && checkRecovery(run.hash, *intake.Recovery, run.platformKeys) == nil {
		record.Recovery = intake.Recovery
	}
	return record
}

// possessionProof returns the proof that this holder has the current master key, nil when it has not.
// A holder with the key signs it; otherwise the proof of the spec is used when it verifies.
func (run *pass) possessionProof() (*PossessionProof, error) {
	if !run.state.Valid() {
		return nil, nil
	}
	if key := run.currentKey(); key != nil {
		proof, err := SignPossession(key, run.hash, run.reference)
		if err != nil {
			return nil, err
		}
		return &proof, nil
	}
	if run.spec.PossessionProof == nil {
		return nil, nil
	}
	proof := PossessionProofFromAPI(*run.spec.PossessionProof)
	if !VerifyPossession(run.state, run.reference, proof) {
		run.problems = append(run.problems, "spec.identity.possessionProof: not a signature of the current master key for this holder")
		return nil, nil
	}
	return &proof, nil
}

// setConditions reports the state of the identity and of the intent on the holder.
func (run *pass) setConditions() {
	run.intakeProblems()

	var proof *PossessionProof
	if status := run.holder.IdentityStatus(); status != nil && status.PossessionProof != nil {
		proof = new(PossessionProofFromAPI(*status.PossessionProof))
	}

	switch {
	case run.state.Invalid != "":
		markInvalidf(run.holder, invalidReason(run.state.Invalid), "%s", invalidMessage(run.state.Invalid))
	case len(run.state.MasterKey) == 0:
		markInvalidf(run.holder, identityv1alpha1.IdentityUnknownReason, "No holder of identity %s publishes an anchor.", run.hash)
	case !run.state.IsMember(run.reference, proof):
		markInvalidf(run.holder, identityv1alpha1.IdentityNotMemberReason, "This holder does not have the master key of identity %s and no statement of the identity names it.", run.hash)
	default:
		conditions.MarkTrue(run.holder, identityv1alpha1.IdentityValid)
	}

	switch {
	case !run.state.Valid():
		conditions.Delete(run.holder, identityv1alpha1.IdentityAnchorVerified)
	case run.state.AnchorStatus == AnchorUnverified:
		conditions.MarkFalse(
			run.holder,
			identityv1alpha1.IdentityAnchorVerified,
			identityv1alpha1.IdentityAnchorUnverifiedReason,
			conditionsv1alpha1.ConditionSeverityWarning,
			"The identity predates signed identities and no platform key has certified its anchor.",
		)
	default:
		conditions.MarkTrue(run.holder, identityv1alpha1.IdentityAnchorVerified)
	}

	if len(run.problems) == 0 {
		conditions.Delete(run.holder, identityv1alpha1.IdentityIntentApplied)
		return
	}
	conditions.MarkFalse(
		run.holder,
		identityv1alpha1.IdentityIntentApplied,
		identityv1alpha1.IdentityIntentRejectedReason,
		conditionsv1alpha1.ConditionSeverityWarning,
		"%s",
		strings.Join(run.problems, "; "),
	)
}

// intakeProblems reports the signed parts of spec.identity that did not verify.
func (run *pass) intakeProblems() {
	intake := run.intake()
	for _, statement := range intake.Evidence {
		if err := checkStatement(run.hash, statement); err != nil {
			run.problems = append(run.problems, "spec.identity.statement: "+err.Error())
			continue
		}
		// A statement that a newer one replaced is not a problem.
		if statement.Generation > run.state.Generation && run.state.Valid() {
			run.problems = append(run.problems, "spec.identity.statement: not signed by the current master key")
		}
	}
	if intake.Certification != nil {
		if err := checkCertification(run.hash, *intake.Certification, run.platformKeys); err != nil {
			run.problems = append(run.problems, "spec.identity.certification: "+err.Error())
		}
	}
	if intake.Recovery != nil {
		if err := checkRecovery(run.hash, *intake.Recovery, run.platformKeys); err != nil {
			run.problems = append(run.problems, "spec.identity.recovery: "+err.Error())
		}
	}
}

func markInvalidf(holder Holder, reason, format string, args ...any) {
	conditions.MarkFalse(holder, identityv1alpha1.IdentityValid, reason, conditionsv1alpha1.ConditionSeverityError, format, args...)
}

func invalidReason(invalid InvalidReason) string {
	switch invalid {
	case ReasonFork:
		return identityv1alpha1.IdentityForkReason
	case ReasonStatementConflict:
		return identityv1alpha1.IdentityStatementConflictReason
	case ReasonAnchorConflict:
		return identityv1alpha1.IdentityAnchorConflictReason
	case ReasonCertificationConflict:
		return identityv1alpha1.IdentityCertificationConflictReason
	case ReasonRecoveryConflict:
		return identityv1alpha1.IdentityRecoveryConflictReason
	default:
		return identityv1alpha1.IdentityVerificationFailedReason
	}
}

func invalidMessage(invalid InvalidReason) string {
	switch invalid {
	case ReasonFork:
		return "One master key of the identity signed two transitions. Nobody serves the identity until a platform recovery."
	case ReasonStatementConflict:
		return "The master key of the identity signed two statements with one generation. Nobody serves the identity until it signs a statement with a higher generation."
	case ReasonAnchorConflict:
		return "Holders of the identity publish different anchors and none is certified. Nobody serves the identity until they agree or a platform key certifies one."
	case ReasonCertificationConflict:
		return "Two certifications of the identity name different anchors. Nobody serves the identity until a platform recovery."
	case ReasonRecoveryConflict:
		return "Two different recoveries of the identity have the highest counter. Nobody serves the identity until a recovery with a higher counter."
	default:
		return "The identity is not valid."
	}
}
