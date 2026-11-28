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

package holders

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"
	toolscache "k8s.io/client-go/tools/cache"

	"github.com/kcp-dev/logicalcluster/v3"
	"github.com/kcp-dev/sdk/apis/cache"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	cachev1alpha1informers "github.com/kcp-dev/sdk/client/informers/externalversions/cache/v1alpha1"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/indexers"
)

// clusterCachedResourceResource is the resource of a ClusterCachedResource in a holder reference.
const clusterCachedResourceResource = "clustercachedresources"

// ClusterCachedResource is the identity view of a ClusterCachedResource.
// Changes made through it change the ClusterCachedResource.
type ClusterCachedResource struct {
	*cachev1alpha1.ClusterCachedResource
}

var _ identity.Holder = ClusterCachedResource{}

// ClusterCachedResourceReference returns the location of the ClusterCachedResource with the name in the logical cluster.
func ClusterCachedResourceReference(cluster logicalcluster.Name, name string) identity.HolderReference {
	return identity.HolderReference{
		Group:    cache.GroupName,
		Resource: clusterCachedResourceResource,
		Cluster:  cluster.String(),
		Name:     name,
	}
}

// Reference returns the location of the ClusterCachedResource.
func (holder ClusterCachedResource) Reference() identity.HolderReference {
	return ClusterCachedResourceReference(logicalcluster.From(holder.ClusterCachedResource), holder.Name)
}

// SecretRef returns spec.identity.secretRef.
func (holder ClusterCachedResource) SecretRef() *corev1.SecretReference {
	if holder.Spec.Identity == nil {
		return nil
	}
	return holder.Spec.Identity.SecretRef
}

// SetSecretRef sets spec.identity.secretRef.
func (holder ClusterCachedResource) SetSecretRef(ref *corev1.SecretReference) {
	if holder.Spec.Identity == nil {
		holder.Spec.Identity = &cachev1alpha1.Identity{}
	}
	holder.Spec.Identity.SecretRef = ref
}

// IdentitySpec returns the identity fields of spec.identity besides the secret reference.
func (holder ClusterCachedResource) IdentitySpec() identityv1alpha1.HolderSpec {
	if holder.Spec.Identity == nil {
		return identityv1alpha1.HolderSpec{}
	}
	return holder.Spec.Identity.HolderSpec
}

// IdentityHash returns status.identityHash.
func (holder ClusterCachedResource) IdentityHash() string {
	return holder.Status.IdentityHash
}

// SetIdentityHash sets status.identityHash.
func (holder ClusterCachedResource) SetIdentityHash(hash string) {
	holder.Status.IdentityHash = hash
}

// IdentityStatus returns status.identity.
func (holder ClusterCachedResource) IdentityStatus() *identityv1alpha1.HolderStatus {
	return holder.Status.Identity
}

// SetIdentityStatus sets status.identity.
func (holder ClusterCachedResource) SetIdentityStatus(status *identityv1alpha1.HolderStatus) {
	holder.Status.Identity = status
}

// RegisterClusterCachedResources makes the ClusterCachedResources of this shard and of the cache server
// known to the resolver and tells it when one of them changes.
// local is nil in a process that only has the informer of the cache server.
// It must be called before the informers are started.
func RegisterClusterCachedResources(resolver *identity.Resolver, local, global cachev1alpha1informers.ClusterCachedResourceClusterInformer) {
	register(resolver, cache.GroupName+"/"+clusterCachedResourceResource, indexers.ClusterCachedResourceByIdentity, indexers.IndexClusterCachedResourceByIdentity, adaptClusterCachedResource,
		informerOf(local), informerOf(global))
}

func adaptClusterCachedResource(obj any) (identity.Holder, error) {
	if tombstone, ok := obj.(toolscache.DeletedFinalStateUnknown); ok {
		obj = tombstone.Obj
	}
	resource, ok := obj.(*cachev1alpha1.ClusterCachedResource)
	if !ok {
		return nil, fmt.Errorf("obj %T is not a ClusterCachedResource", obj)
	}
	return ClusterCachedResource{ClusterCachedResource: resource}, nil
}
