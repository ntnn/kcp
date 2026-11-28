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

package clustercachedresources

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kcp-dev/logicalcluster/v3"
	"github.com/kcp-dev/sdk/apis/cache"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"

	"github.com/kcp-dev/kcp/pkg/identity"
)

// holderResource is the resource a ClusterCachedResource is named by in the log of an identity.
const holderResource = "clustercachedresources"

// Holder adapts a ClusterCachedResource to the shared handling of identities.
type Holder struct {
	resource *cachev1alpha1.ClusterCachedResource
}

var _ identity.Holder = Holder{}

// NewHolder returns the holder of the identity of resource.
// Setters change resource.
func NewHolder(resource *cachev1alpha1.ClusterCachedResource) Holder {
	return Holder{resource: resource}
}

// Reference names the ClusterCachedResource by group, resource, logical cluster and name.
func (holder Holder) Reference() identity.HolderReference {
	return identity.HolderReference{
		Group:    cache.GroupName,
		Resource: holderResource,
		Cluster:  logicalcluster.From(holder.resource).String(),
		Name:     holder.resource.Name,
	}
}

// Meta returns the metadata of the ClusterCachedResource.
func (holder Holder) Meta() metav1.Object {
	return holder.resource
}

// SecretRef returns spec.identity.secretRef.
func (holder Holder) SecretRef() *corev1.SecretReference {
	if holder.resource.Spec.Identity == nil {
		return nil
	}
	return holder.resource.Spec.Identity.SecretRef
}

// Spec returns the identity fields of spec.identity.
func (holder Holder) Spec() identityv1alpha1.HolderSpec {
	if holder.resource.Spec.Identity == nil {
		return identityv1alpha1.HolderSpec{}
	}
	return holder.resource.Spec.Identity.HolderSpec
}

// IdentityHash returns status.identityHash.
func (holder Holder) IdentityHash() string {
	return holder.resource.Status.IdentityHash
}

// SetIdentityHash sets status.identityHash.
func (holder Holder) SetIdentityHash(hash string) {
	holder.resource.Status.IdentityHash = hash
}

// Status returns status.identity.
func (holder Holder) Status() *identityv1alpha1.HolderStatus {
	return holder.resource.Status.Identity
}

// SetStatus sets status.identity.
func (holder Holder) SetStatus(status *identityv1alpha1.HolderStatus) {
	holder.resource.Status.Identity = status
}

// Conditions returns the ClusterCachedResource.
func (holder Holder) Conditions() conditions.Setter {
	return holder.resource
}

// ValidCondition returns the IdentityValid condition of a ClusterCachedResource.
func (holder Holder) ValidCondition() conditionsv1alpha1.ConditionType {
	return cachev1alpha1.ClusterCachedResourceIdentityValid
}
