/*
Copyright 2025 The kcp Authors.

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

package v1alpha1

import (
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
)

const (
	// RotateAnnotation requests a rotation of the key of the identity a holder
	// has authority over. Its value is the position of the last event of the log,
	// the length of status.identity.log minus one. The holder rotates while the
	// value names the last event, so one request rotates once.
	RotateAnnotation = "identity.kcp.io/rotate"

	// ReplaceSuccessorKeyAnnotation requests a new successor key of a holder. Its
	// value is status.identity.successorKeyDigest, the digest of the key to discard:
	// the holder replaces the key while the value names it, so one request replaces
	// once. It is for a secret that leaked: a recovery that commits to a key the
	// thief has a copy of gives the identity back to the thief.
	ReplaceSuccessorKeyAnnotation = "identity.kcp.io/replace-successor-key"

	// HandoverFinalizer keeps a holder that handed its authority over
	// until its successor has stored the handover event.
	HandoverFinalizer = "identity.kcp.io/handover"
)

// These are conditions and reasons shared by every kind that holds an identity.
const (
	// LogVerified tells whether the hash of the identity is tied to its log.
	// It is false for a legacy identity the platform log does not certify.
	LogVerified conditionsv1alpha1.ConditionType = "IdentityLogVerified"

	// LogUncertifiedReason is the reason of a false LogVerified condition.
	LogUncertifiedReason = "LogUncertified"

	// LogHasCapacity tells whether the log of the identity takes further events.
	LogHasCapacity conditionsv1alpha1.ConditionType = "IdentityLogHasCapacity"

	// LogFullReason is the reason of a false LogHasCapacity condition.
	// Only a recovery continues a full log.
	LogFullReason = "LogFull"

	// ForkedReason is a reason of a false IdentityValid condition:
	// the log holds two events at one position.
	ForkedReason = "IdentityForked"

	// NotMemberReason is a reason of a false IdentityValid condition:
	// the log does not name the holder and the holder has no shared member proof.
	NotMemberReason = "IdentityNotMember"

	// LogInvalidReason is a reason of a false IdentityValid condition:
	// the log does not verify.
	LogInvalidReason = "IdentityLogInvalid"

	// PinRefusedReason is a reason of a false APIExportValid condition of an APIBinding:
	// the log of the identity of the APIExport does not extend what the binding pinned.
	PinRefusedReason = "IdentityLogDoesNotExtendPin"

	// KeyAvailable tells whether the secret of the holder has the key
	// a requested rotation or handover needs.
	KeyAvailable conditionsv1alpha1.ConditionType = "IdentityKeyAvailable"

	// KeyMissingReason is the reason of a false KeyAvailable condition.
	// The holder does not generate a key in place of a missing one.
	KeyMissingReason = "IdentityKeyMissing"
)

// LogStatus tells how the hash of an identity is tied to its log.
//
// +kubebuilder:validation:Enum=Native;Certified;Unverified
type LogStatus string

const (
	// LogStatusNative is an identity whose hash is the digest of its inception event.
	LogStatusNative LogStatus = "Native"
	// LogStatusCertified is a legacy identity the platform log ties to its log.
	LogStatusCertified LogStatus = "Certified"
	// LogStatusUnverified is a legacy identity nothing ties to its log.
	LogStatusUnverified LogStatus = "Unverified"
)

// HolderSpec is what the owner of a holder wants of its identity.
// It is inlined into spec.identity of every kind that holds an identity
// and takes effect with the KeyEventIdentities feature gate.
type HolderSpec struct {
	// hash joins the holder to an existing identity instead of creating one.
	// The holder serves the identity once the log of the identity names it as member.
	//
	// +optional
	// +kubebuilder:validation:Pattern=`^[a-f0-9]{64}$`
	Hash string `json:"hash,omitempty"`

	// members are the other holders that serve the identity. The holder itself
	// is always a member. Only the first member of the last event of the log
	// changes the members, a change rotates the key.
	//
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=15
	Members []HolderReference `json:"members,omitempty"`

	// successor hands the authority over the identity to another holder.
	//
	// +optional
	Successor *Successor `json:"successor,omitempty"`

	// revokeSharedSecret stops holders from being members that only reference
	// or copy the secret of the identity and are not named in members.
	// It cannot be undone.
	//
	// +optional
	RevokeSharedSecret bool `json:"revokeSharedSecret,omitempty"`

	// recovery holds events to take into the log of the identity,
	// most of all a recovery event the platform log seals.
	// Events that do not verify are ignored.
	//
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=128
	Recovery []Event `json:"recovery,omitempty"`
}

// Successor names the holder that receives the authority over an identity.
type Successor struct {
	// holder is the holder that receives the authority.
	//
	// +required
	Holder HolderReference `json:"holder"`

	// keyDigest is the digest of the successor key of that holder.
	// It must be read from the workspace of the successor itself.
	//
	// +required
	// +kubebuilder:validation:Pattern=`^[a-f0-9]{64}$`
	KeyDigest string `json:"keyDigest"`
}

// HolderStatus is what a holder knows of its identity.
// Nothing in it is trusted because it is written here:
// every reader verifies the log.
type HolderStatus struct {
	// log is the chain of events of the identity,
	// merged from every holder of the identity.
	//
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=128
	Log []Event `json:"log,omitempty"`

	// fork holds two competing events that follow the last event of log.
	// An identity with a fork is invalid until a recovery.
	//
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=2
	Fork []Event `json:"fork,omitempty"`

	// sharedMemberProof shows that the holder has the shared member key
	// of the identity: its secret is the secret of the identity or a copy of it.
	//
	// +optional
	SharedMemberProof *SharedMemberProof `json:"sharedMemberProof,omitempty"`

	// successorKeyDigest is the digest of a key of the holder that no event
	// committed to yet. A handover or a recovery commits to it.
	//
	// +optional
	// +kubebuilder:validation:Pattern=`^[a-f0-9]{64}$`
	SuccessorKeyDigest string `json:"successorKeyDigest,omitempty"`

	// logStatus tells how the hash of the identity is tied to its log.
	//
	// +optional
	LogStatus LogStatus `json:"logStatus,omitempty"`
}
