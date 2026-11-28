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
	"testing"

	"github.com/stretchr/testify/assert"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
)

// fakeHolder is a holder that is no API object.
type fakeHolder struct {
	metav1.TypeMeta
	metav1.ObjectMeta

	reference  HolderReference
	secretRef  *corev1.SecretReference
	spec       identityv1alpha1.HolderSpec
	hash       string
	status     *identityv1alpha1.HolderStatus
	conditions conditionsv1alpha1.Conditions
}

var _ Holder = &fakeHolder{}

func (holder *fakeHolder) DeepCopyObject() runtime.Object {
	clone := *holder
	return &clone
}

func (holder *fakeHolder) GetConditions() conditionsv1alpha1.Conditions {
	return holder.conditions
}

func (holder *fakeHolder) SetConditions(conditions conditionsv1alpha1.Conditions) {
	holder.conditions = conditions
}

func (holder *fakeHolder) Reference() HolderReference {
	return holder.reference
}

func (holder *fakeHolder) SecretRef() *corev1.SecretReference {
	return holder.secretRef
}

func (holder *fakeHolder) SetSecretRef(ref *corev1.SecretReference) {
	holder.secretRef = ref
}

func (holder *fakeHolder) IdentitySpec() identityv1alpha1.HolderSpec {
	return holder.spec
}

func (holder *fakeHolder) IdentityHash() string {
	return holder.hash
}

func (holder *fakeHolder) SetIdentityHash(hash string) {
	holder.hash = hash
}

func (holder *fakeHolder) IdentityStatus() *identityv1alpha1.HolderStatus {
	return holder.status
}

func (holder *fakeHolder) SetIdentityStatus(status *identityv1alpha1.HolderStatus) {
	holder.status = status
}

func TestPublish(t *testing.T) {
	t.Parallel()

	fix := newFixture(t)

	t.Run("holder without status publishes its location only", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, Published{Reference: fix.owner}, Publish(&fakeHolder{reference: fix.owner}))
	})

	t.Run("holder with status publishes its record and its proof", func(t *testing.T) {
		t.Parallel()

		published := Publish(&fakeHolder{
			reference: fix.owner,
			status: &identityv1alpha1.HolderStatus{
				Anchor:          fix.anchor(),
				PossessionProof: &identityv1alpha1.PossessionProof{Signature: []byte("signature")},
			},
		})

		assert.Equal(t, fix.owner, published.Reference)
		assert.Equal(t, Record{Anchor: fix.anchor()}, published.Record)
		assert.Equal(t, &PossessionProof{Signature: []byte("signature")}, published.Proof)
	})
}
