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

package apiexport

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
	"github.com/kcp-dev/kcp/pkg/tombstone"
)

// holderResource is the resource of an APIExport in a holder reference.
const holderResource = "apiexports"

// Holder is the identity view of an APIExport.
// Changes made through it change the APIExport.
type Holder struct {
	*apisv1alpha2.APIExport
}

var _ identity.Holder = Holder{}

// Reference returns the location of the APIExport.
func (holder Holder) Reference() identity.HolderReference {
	return identity.HolderReference{
		Group:    apis.GroupName,
		Resource: holderResource,
		Cluster:  logicalcluster.From(holder.APIExport).String(),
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
		holder.Spec.Identity = &apisv1alpha2.Identity{}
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

// RegisterHolders makes the APIExports of this shard and of the cache server known to the resolver
// and tells it when one of them changes.
// It must be called before the informers are started.
func RegisterHolders(resolver *identity.Resolver, local, global apisv1alpha2informers.APIExportClusterInformer) {
	for _, informer := range []cache.SharedIndexInformer{local.Informer(), global.Informer()} {
		indexers.AddIfNotPresentOrDie(informer.GetIndexer(), cache.Indexers{
			indexers.APIExportByIdentity: indexers.IndexAPIExportByIdentity,
		})
		_, _ = informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
			AddFunc: func(obj any) {
				resolver.Changed(identityHashOf(obj))
			},
			UpdateFunc: func(oldObj, newObj any) {
				before, after := identityHashOf(oldObj), identityHashOf(newObj)
				resolver.Changed(after)
				if before != after {
					resolver.Changed(before)
				}
			},
			DeleteFunc: func(obj any) {
				resolver.Changed(identityHashOf(tombstone.Obj[*apisv1alpha2.APIExport](obj)))
			},
		})
	}

	resolver.Register(apis.GroupName+"/"+holderResource, identity.WhenSynced(
		identity.IndexedHolders(local.Informer().GetIndexer(), global.Informer().GetIndexer(), indexers.APIExportByIdentity, adaptHolder),
		local.Informer().HasSynced,
		global.Informer().HasSynced,
	))
}

// identityHashOf returns the identity hash of an APIExport from an informer, empty for anything else.
func identityHashOf(obj any) string {
	export, ok := obj.(*apisv1alpha2.APIExport)
	if !ok || export == nil {
		return ""
	}
	return export.Status.IdentityHash
}

func adaptHolder(obj any) (identity.Holder, error) {
	export, ok := obj.(*apisv1alpha2.APIExport)
	if !ok {
		return nil, fmt.Errorf("obj %T is not an APIExport", obj)
	}
	return Holder{APIExport: export}, nil
}
