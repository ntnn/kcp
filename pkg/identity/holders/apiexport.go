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
	"k8s.io/client-go/tools/cache"

	"github.com/kcp-dev/logicalcluster/v3"
	"github.com/kcp-dev/sdk/apis/apis"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	apisv1alpha2informers "github.com/kcp-dev/sdk/client/informers/externalversions/apis/v1alpha2"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/indexers"
)

// apiExportResource is the resource of an APIExport in a holder reference.
const apiExportResource = "apiexports"

// APIExport is the identity view of an APIExport.
// Changes made through it change the APIExport.
type APIExport struct {
	*apisv1alpha2.APIExport
}

var _ identity.Holder = APIExport{}

// APIExportReference returns the location of the APIExport with the name in the logical cluster.
func APIExportReference(cluster logicalcluster.Name, name string) identity.HolderReference {
	return identity.HolderReference{
		Group:    apis.GroupName,
		Resource: apiExportResource,
		Cluster:  cluster.String(),
		Name:     name,
	}
}

// Reference returns the location of the APIExport.
func (holder APIExport) Reference() identity.HolderReference {
	return APIExportReference(logicalcluster.From(holder.APIExport), holder.Name)
}

// SecretRef returns spec.identity.secretRef.
func (holder APIExport) SecretRef() *corev1.SecretReference {
	if holder.Spec.Identity == nil {
		return nil
	}
	return holder.Spec.Identity.SecretRef
}

// SetSecretRef sets spec.identity.secretRef.
func (holder APIExport) SetSecretRef(ref *corev1.SecretReference) {
	if holder.Spec.Identity == nil {
		holder.Spec.Identity = &apisv1alpha2.Identity{}
	}
	holder.Spec.Identity.SecretRef = ref
}

// IdentitySpec returns the identity fields of spec.identity besides the secret reference.
func (holder APIExport) IdentitySpec() identityv1alpha1.HolderSpec {
	if holder.Spec.Identity == nil {
		return identityv1alpha1.HolderSpec{}
	}
	return holder.Spec.Identity.HolderSpec
}

// IdentityHash returns status.identityHash.
func (holder APIExport) IdentityHash() string {
	return holder.Status.IdentityHash
}

// SetIdentityHash sets status.identityHash.
func (holder APIExport) SetIdentityHash(hash string) {
	holder.Status.IdentityHash = hash
}

// IdentityStatus returns status.identity.
func (holder APIExport) IdentityStatus() *identityv1alpha1.HolderStatus {
	return holder.Status.Identity
}

// SetIdentityStatus sets status.identity.
func (holder APIExport) SetIdentityStatus(status *identityv1alpha1.HolderStatus) {
	holder.Status.Identity = status
}

// RegisterAPIExports makes the APIExports of this shard and of the cache server known to the resolver
// and tells it when one of them changes.
// local is nil in a process that only has the informer of the cache server.
// It must be called before the informers are started.
func RegisterAPIExports(resolver *identity.Resolver, local, global apisv1alpha2informers.APIExportClusterInformer) {
	register(resolver, apis.GroupName+"/"+apiExportResource, indexers.APIExportByIdentity, indexers.IndexAPIExportByIdentity, adaptAPIExport,
		informerOf(local), informerOf(global))
}

func adaptAPIExport(obj any) (identity.Holder, error) {
	if tombstone, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = tombstone.Obj
	}
	export, ok := obj.(*apisv1alpha2.APIExport)
	if !ok {
		return nil, fmt.Errorf("obj %T is not an APIExport", obj)
	}
	return APIExport{APIExport: export}, nil
}
