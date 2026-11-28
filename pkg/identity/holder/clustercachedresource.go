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

package holder

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"

	"github.com/kcp-dev/logicalcluster/v3"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/indexers"
)

// clusterCachedResourceResource is the resource a ClusterCachedResource is named by in the log of an identity.
const clusterCachedResourceResource = "clustercachedresources"

// ClusterCachedResource adapts a ClusterCachedResource to the shared handling of identities.
type ClusterCachedResource struct {
	resource *cachev1alpha1.ClusterCachedResource
}

var _ identity.Holder = ClusterCachedResource{}

// ForClusterCachedResource returns the holder of the identity of resource.
// Setters change resource.
func ForClusterCachedResource(resource *cachev1alpha1.ClusterCachedResource) ClusterCachedResource {
	return ClusterCachedResource{resource: resource}
}

// Reference names the ClusterCachedResource by group, resource, logical cluster and name.
func (holder ClusterCachedResource) Reference() identity.HolderReference {
	return identity.HolderReference{
		Group:    cachev1alpha1.SchemeGroupVersion.Group,
		Resource: clusterCachedResourceResource,
		Cluster:  logicalcluster.From(holder.resource).String(),
		Name:     holder.resource.Name,
	}
}

// Meta returns the metadata of the ClusterCachedResource.
func (holder ClusterCachedResource) Meta() metav1.Object {
	return holder.resource
}

// SecretRef returns spec.identity.secretRef.
func (holder ClusterCachedResource) SecretRef() *corev1.SecretReference {
	if holder.resource.Spec.Identity == nil {
		return nil
	}
	return holder.resource.Spec.Identity.SecretRef
}

// Spec returns the identity fields of spec.identity.
func (holder ClusterCachedResource) Spec() identityv1alpha1.HolderSpec {
	if holder.resource.Spec.Identity == nil {
		return identityv1alpha1.HolderSpec{}
	}
	return holder.resource.Spec.Identity.HolderSpec
}

// IdentityHash returns status.identityHash.
func (holder ClusterCachedResource) IdentityHash() string {
	return holder.resource.Status.IdentityHash
}

// SetIdentityHash sets status.identityHash.
func (holder ClusterCachedResource) SetIdentityHash(hash string) {
	holder.resource.Status.IdentityHash = hash
}

// Status returns status.identity.
func (holder ClusterCachedResource) Status() *identityv1alpha1.HolderStatus {
	return holder.resource.Status.Identity
}

// SetStatus sets status.identity.
func (holder ClusterCachedResource) SetStatus(status *identityv1alpha1.HolderStatus) {
	holder.resource.Status.Identity = status
}

// Conditions returns the ClusterCachedResource.
func (holder ClusterCachedResource) Conditions() conditions.Setter {
	return holder.resource
}

// ValidCondition returns the IdentityValid condition of a ClusterCachedResource.
func (holder ClusterCachedResource) ValidCondition() conditionsv1alpha1.ConditionType {
	return cachev1alpha1.ClusterCachedResourceIdentityValid
}

// ClusterCachedResources returns the lookup of the ClusterCachedResources that claim an
// identity hash in the indexers, which need the ClusterCachedResourceByIdentity index.
// A ClusterCachedResource that is in several indexers counts once, as the first indexer has it.
func ClusterCachedResources(resourceIndexers ...cache.Indexer) identity.Lookup {
	return func(hash string) ([]identity.Holder, error) {
		var holders []identity.Holder
		seen := map[identity.HolderReference]bool{}
		for _, indexer := range resourceIndexers {
			resources, err := indexers.ByIndex[*cachev1alpha1.ClusterCachedResource](indexer, indexers.ClusterCachedResourceByIdentity, hash)
			if err != nil {
				return nil, err
			}
			for _, resource := range resources {
				holder := ForClusterCachedResource(resource)
				if seen[holder.Reference()] {
					continue
				}
				seen[holder.Reference()] = true
				holders = append(holders, holder)
			}
		}
		return holders, nil
	}
}
