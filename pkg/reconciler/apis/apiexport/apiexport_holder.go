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
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"

	"github.com/kcp-dev/logicalcluster/v3"
	"github.com/kcp-dev/sdk/apis/apis"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/indexers"
)

// holderResource is the resource an APIExport is named by in the log of an identity.
const holderResource = "apiexports"

// Holder adapts an APIExport to the shared handling of identities.
type Holder struct {
	export *apisv1alpha2.APIExport
}

var _ identity.Holder = Holder{}

// NewHolder returns the holder of the identity of export.
// Setters change export.
func NewHolder(export *apisv1alpha2.APIExport) Holder {
	return Holder{export: export}
}

// Reference names the APIExport by group, resource, logical cluster and name.
func (holder Holder) Reference() identity.HolderReference {
	return identity.HolderReference{
		Group:    apis.GroupName,
		Resource: holderResource,
		Cluster:  logicalcluster.From(holder.export).String(),
		Name:     holder.export.Name,
	}
}

// Meta returns the metadata of the APIExport.
func (holder Holder) Meta() metav1.Object {
	return holder.export
}

// SecretRef returns spec.identity.secretRef.
func (holder Holder) SecretRef() *corev1.SecretReference {
	if holder.export.Spec.Identity == nil {
		return nil
	}
	return holder.export.Spec.Identity.SecretRef
}

// Spec returns the identity fields of spec.identity.
func (holder Holder) Spec() identityv1alpha1.HolderSpec {
	if holder.export.Spec.Identity == nil {
		return identityv1alpha1.HolderSpec{}
	}
	return holder.export.Spec.Identity.HolderSpec
}

// IdentityHash returns status.identityHash.
func (holder Holder) IdentityHash() string {
	return holder.export.Status.IdentityHash
}

// SetIdentityHash sets status.identityHash.
func (holder Holder) SetIdentityHash(hash string) {
	holder.export.Status.IdentityHash = hash
}

// Status returns status.identity.
func (holder Holder) Status() *identityv1alpha1.HolderStatus {
	return holder.export.Status.Identity
}

// SetStatus sets status.identity.
func (holder Holder) SetStatus(status *identityv1alpha1.HolderStatus) {
	holder.export.Status.Identity = status
}

// Conditions returns the APIExport.
func (holder Holder) Conditions() conditions.Setter {
	return holder.export
}

// ValidCondition returns the IdentityValid condition of an APIExport.
func (holder Holder) ValidCondition() conditionsv1alpha1.ConditionType {
	return apisv1alpha2.APIExportIdentityValid
}

// HolderLookup returns the lookup of the APIExports that claim an identity hash:
// those of this shard and those replicated from other shards.
// Both indexers need the APIExportByIdentity index.
// A copy of this shard is preferred over its replica, it is the newer one.
func HolderLookup(local, global cache.Indexer) identity.Lookup {
	return func(hash string) ([]identity.Holder, error) {
		var holders []identity.Holder
		seen := map[identity.HolderReference]bool{}
		for _, indexer := range []cache.Indexer{local, global} {
			exports, err := indexers.ByIndex[*apisv1alpha2.APIExport](indexer, indexers.APIExportByIdentity, hash)
			if err != nil {
				return nil, err
			}
			for _, export := range exports {
				holder := NewHolder(export)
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
