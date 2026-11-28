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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
)

// Holder is an object that holds an identity, such as an APIExport.
// Every kind of holder has one adapter, the log is handled the same for all.
type Holder interface {
	// Reference names the holder the way the log of an identity does.
	Reference() HolderReference
	// Meta returns the metadata of the object.
	Meta() metav1.Object
	// SecretRef returns the reference to the secret with the keys of the holder.
	SecretRef() *corev1.SecretReference
	// Spec returns what the owner of the holder wants of its identity.
	Spec() identityv1alpha1.HolderSpec
	// IdentityHash returns the hash in the status of the holder.
	// It is a claim, not a proof.
	IdentityHash() string
	SetIdentityHash(hash string)
	// Status returns the log the holder stores, nil without one.
	Status() *identityv1alpha1.HolderStatus
	SetStatus(status *identityv1alpha1.HolderStatus)
	// Conditions returns the object the conditions of the holder are set on.
	Conditions() conditions.Setter
	// ValidCondition returns the condition type that tells
	// whether the holder serves its identity.
	ValidCondition() conditionsv1alpha1.ConditionType
}
