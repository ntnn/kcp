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

package v1alpha1

import (
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
)

const (
	// NewMasterKeyAnnotation asks a holder for a master key of its own.
	// A holder that has the current master key replaces it.
	// Any other holder generates a key and offers it in status.identity.keyOffer,
	// to be named as successor by the holder that has the current master key.
	// The annotation is removed once the key is the master key of the identity.
	NewMasterKeyAnnotation = "identity.kcp.io/new-master-key"

	// HandoverFinalizer keeps a holder that handed its identity to a successor
	// until another holder stores the transition.
	HandoverFinalizer = "identity.kcp.io/handover"
)

const (
	// PlatformKeysDigestAnnotation is set by a shard on its own Shard object.
	// Its value is a digest of the platform keys the shard accepts certifications and recoveries from.
	// It is set with the IdentityStatements feature gate only.
	PlatformKeysDigestAnnotation = "identity.kcp.io/platform-keys-digest"

	// PlatformKeysInSync is a condition on the Shard object, set by the owning shard.
	// It is True when every other shard publishes the same digest of platform keys.
	PlatformKeysInSync conditionsv1alpha1.ConditionType = "IdentityPlatformKeysInSync"

	// PlatformKeysDifferReason means another shard accepts other platform keys,
	// or publishes none because it runs without the IdentityStatements feature gate.
	// The shards do not agree on which identities are valid until their settings are equal.
	PlatformKeysDifferReason = "PlatformKeysDiffer"
)

const (
	// IdentityValid says whether the holder may serve its identity.
	// It has the same type on every kind of holder.
	IdentityValid conditionsv1alpha1.ConditionType = "IdentityValid"

	// IdentityVerificationFailedReason means the identity secret or spec.identity is unusable.
	IdentityVerificationFailedReason = "IdentityVerificationFailed"
	// IdentityGenerationFailedReason means the identity secret could not be created.
	IdentityGenerationFailedReason = "IdentityGenerationFailed"
	// IdentityUnknownReason means no holder of the identity publishes an anchor.
	IdentityUnknownReason = "IdentityUnknown"
	// IdentityNotMemberReason means the holder neither has the master key nor is named by the identity.
	IdentityNotMemberReason = "IdentityNotMember"
	// IdentityForkReason means one master key signed two transitions. Only a recovery repairs it.
	IdentityForkReason = "IdentityFork"
	// IdentityStatementConflictReason means the master key signed two statements with one generation.
	// A statement with a higher generation repairs it.
	IdentityStatementConflictReason = "IdentityStatementConflict"
	// IdentityAnchorConflictReason means holders of an uncertified identity publish different anchors.
	IdentityAnchorConflictReason = "IdentityAnchorConflict"
	// IdentityCertificationConflictReason means two certifications name different anchors.
	// Only a recovery repairs it.
	IdentityCertificationConflictReason = "IdentityCertificationConflict"
	// IdentityRecoveryConflictReason means two different recoveries have the highest counter.
	// A recovery with a higher counter repairs it.
	IdentityRecoveryConflictReason = "IdentityRecoveryConflict"
)

const (
	// IdentityNotServedReason is the reason on a consumer of an identity, such as an APIBinding,
	// whose provider may not serve the identity it claims.
	IdentityNotServedReason = "IdentityNotServed"

	// IdentityPinMismatchReason is the reason on a consumer of an identity, such as an APIBinding,
	// when the state of the identity does not extend what the consumer accepted before:
	// it is older, or it starts from another master key without a newer recovery.
	IdentityPinMismatchReason = "IdentityPinMismatch"
)

const (
	// IdentityAnchorVerified says whether the anchor of the identity is proven:
	// by the identity hash itself, by a platform certification or by a platform recovery.
	IdentityAnchorVerified conditionsv1alpha1.ConditionType = "IdentityAnchorVerified"

	// IdentityAnchorUnverifiedReason means the identity predates signed identities
	// and no platform key has certified its anchor.
	IdentityAnchorUnverifiedReason = "LegacyAnchorUnverified"
)

const (
	// IdentityIntentApplied says whether everything in spec.identity took effect.
	IdentityIntentApplied conditionsv1alpha1.ConditionType = "IdentityIntentApplied"

	// IdentityIntentRejectedReason means a part of spec.identity did not verify or cannot be carried out.
	// The message names every such part.
	IdentityIntentRejectedReason = "IdentityIntentRejected"
)
