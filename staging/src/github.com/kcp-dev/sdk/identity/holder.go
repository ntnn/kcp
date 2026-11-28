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
	corev1 "k8s.io/api/core/v1"

	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
)

// Holder is an object that holds an identity,
// seen through the fields every kind of holder has.
type Holder interface {
	// Setter gives access to metadata and conditions of the object.
	conditions.Setter

	// Reference returns the location of the holder.
	Reference() HolderReference

	// SecretRef returns the reference to the identity secret, nil without one.
	SecretRef() *corev1.SecretReference
	SetSecretRef(ref *corev1.SecretReference)

	// IdentitySpec returns what the owner wants for the identity, zero when nothing is set.
	IdentitySpec() identityv1alpha1.HolderSpec

	IdentityHash() string
	SetIdentityHash(hash string)

	// IdentityStatus returns what the holder publishes about the identity, nil when nothing is.
	IdentityStatus() *identityv1alpha1.HolderStatus
	SetIdentityStatus(status *identityv1alpha1.HolderStatus)
}

// Published is the part of a holder that others verify:
// where it is and what it publishes.
type Published struct {
	Reference HolderReference
	Record    Record
	// Proof is the possession proof of the holder, nil without one.
	Proof *PossessionProof
}

// Publish returns what the holder publishes about its identity.
func Publish(holder Holder) Published {
	status := holder.IdentityStatus()
	published := Published{
		Reference: holder.Reference(),
		Record:    RecordFromAPI(status),
	}
	if status != nil && status.PossessionProof != nil {
		published.Proof = new(PossessionProofFromAPI(*status.PossessionProof))
	}
	return published
}
