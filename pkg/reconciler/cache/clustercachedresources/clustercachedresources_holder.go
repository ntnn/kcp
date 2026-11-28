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

	"github.com/kcp-dev/logicalcluster/v3"
	"github.com/kcp-dev/sdk/apis/cache"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"

	"github.com/kcp-dev/kcp/pkg/identity"
)

// holderResource is the resource of a ClusterCachedResource in a holder reference.
const holderResource = "clustercachedresources"

// Holder is the identity view of a ClusterCachedResource.
// Changes made through it change the ClusterCachedResource.
type Holder struct {
	*cachev1alpha1.ClusterCachedResource
}

var _ identity.Holder = Holder{}

// Reference returns the location of the ClusterCachedResource.
func (holder Holder) Reference() identity.HolderReference {
	return identity.HolderReference{
		Group:    cache.GroupName,
		Resource: holderResource,
		Cluster:  logicalcluster.From(holder.ClusterCachedResource).String(),
		Name:     holder.Name,
	}
}

// SecretRef returns spec.identity.secretRef.
func (holder Holder) SecretRef() *corev1.SecretReference {
	if holder.Spec.Identity == nil {
		return nil
	}
	return holder.Spec.Identity.SecretRef
}

// SetSecretRef sets spec.identity.secretRef.
func (holder Holder) SetSecretRef(ref *corev1.SecretReference) {
	if holder.Spec.Identity == nil {
		holder.Spec.Identity = &cachev1alpha1.Identity{}
	}
	holder.Spec.Identity.SecretRef = ref
}

// IdentitySpec returns the identity fields of spec.identity besides the secret reference.
func (holder Holder) IdentitySpec() identityv1alpha1.HolderSpec {
	if holder.Spec.Identity == nil {
		return identityv1alpha1.HolderSpec{}
	}
	return holder.Spec.Identity.HolderSpec
}

// IdentityHash returns status.identityHash.
func (holder Holder) IdentityHash() string {
	return holder.Status.IdentityHash
}

// SetIdentityHash sets status.identityHash.
func (holder Holder) SetIdentityHash(hash string) {
	holder.Status.IdentityHash = hash
}

// IdentityStatus returns status.identity.
func (holder Holder) IdentityStatus() *identityv1alpha1.HolderStatus {
	return holder.Status.Identity
}

// SetIdentityStatus sets status.identity.
func (holder Holder) SetIdentityStatus(status *identityv1alpha1.HolderStatus) {
	holder.Status.Identity = status
}
