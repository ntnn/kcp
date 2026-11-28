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
	"cmp"
	"slices"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/indexers"
)

// apiExportResource is the resource an APIExport is named by in the log of an identity.
const apiExportResource = "apiexports"

// APIExport adapts an APIExport to the shared handling of identities.
type APIExport struct {
	export *apisv1alpha2.APIExport
}

var _ identity.Holder = APIExport{}

// ForAPIExport returns the holder of the identity of export.
// Setters change export.
func ForAPIExport(export *apisv1alpha2.APIExport) APIExport {
	return APIExport{export: export}
}

// Reference names the APIExport by group, resource, logical cluster and name.
func (holder APIExport) Reference() identity.HolderReference {
	return identity.HolderReference{
		Group:    apisv1alpha2.SchemeGroupVersion.Group,
		Resource: apiExportResource,
		Cluster:  logicalcluster.From(holder.export).String(),
		Name:     holder.export.Name,
	}
}

// Meta returns the metadata of the APIExport.
func (holder APIExport) Meta() metav1.Object {
	return holder.export
}

// SecretRef returns spec.identity.secretRef.
func (holder APIExport) SecretRef() *corev1.SecretReference {
	if holder.export.Spec.Identity == nil {
		return nil
	}
	return holder.export.Spec.Identity.SecretRef
}

// Spec returns the identity fields of spec.identity.
func (holder APIExport) Spec() identityv1alpha1.HolderSpec {
	if holder.export.Spec.Identity == nil {
		return identityv1alpha1.HolderSpec{}
	}
	return holder.export.Spec.Identity.HolderSpec
}

// IdentityHash returns status.identityHash.
func (holder APIExport) IdentityHash() string {
	return holder.export.Status.IdentityHash
}

// SetIdentityHash sets status.identityHash.
func (holder APIExport) SetIdentityHash(hash string) {
	holder.export.Status.IdentityHash = hash
}

// Status returns status.identity.
func (holder APIExport) Status() *identityv1alpha1.HolderStatus {
	return holder.export.Status.Identity
}

// SetStatus sets status.identity.
func (holder APIExport) SetStatus(status *identityv1alpha1.HolderStatus) {
	holder.export.Status.Identity = status
}

// Conditions returns the APIExport.
func (holder APIExport) Conditions() conditions.Setter {
	return holder.export
}

// ValidCondition returns the IdentityValid condition of an APIExport.
func (holder APIExport) ValidCondition() conditionsv1alpha1.ConditionType {
	return apisv1alpha2.APIExportIdentityValid
}

// APIExports returns the lookup of the APIExports that claim an identity hash in the
// indexers, which need the APIExportByIdentity index. An APIExport that is in several
// indexers counts once, as the first indexer has it: pass the indexer of this shard
// before the one of the cache server, whose replica is the older copy.
func APIExports(exportIndexers ...cache.Indexer) identity.Lookup {
	return func(hash string) ([]identity.Holder, error) {
		var holders []identity.Holder
		seen := map[identity.HolderReference]bool{}
		for _, indexer := range exportIndexers {
			exports, err := indexers.ByIndex[*apisv1alpha2.APIExport](indexer, indexers.APIExportByIdentity, hash)
			if err != nil {
				return nil, err
			}
			for _, export := range exports {
				holder := ForAPIExport(export)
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

// IsMember tells whether export serves the identity its status claims.
// An APIExport without an identity hash is no member of anything.
func IsMember(resolver *identity.Resolver, export *apisv1alpha2.APIExport) (bool, error) {
	if export.Status.IdentityHash == "" {
		return false, nil
	}
	resolution, err := resolver.Resolve(export.Status.IdentityHash)
	if err != nil {
		return false, err
	}
	return resolution.Valid() && resolution.IsMember(ForAPIExport(export).Reference()), nil
}

// Members returns the APIExports of exports that serve the identity hash,
// sorted by logical cluster then name. What an APIExport says of itself does not count.
func Members(resolver *identity.Resolver, hash string, exports []*apisv1alpha2.APIExport) ([]*apisv1alpha2.APIExport, error) {
	resolution, err := resolver.Resolve(hash)
	if err != nil {
		return nil, err
	}
	if !resolution.Valid() {
		return nil, nil
	}

	var members []*apisv1alpha2.APIExport
	for _, export := range exports {
		if export.Status.IdentityHash == hash && resolution.IsMember(ForAPIExport(export).Reference()) {
			members = append(members, export)
		}
	}
	slices.SortFunc(members, func(a, b *apisv1alpha2.APIExport) int {
		return cmp.Or(
			cmp.Compare(logicalcluster.From(a).String(), logicalcluster.From(b).String()),
			cmp.Compare(a.Name, b.Name),
		)
	})
	return members, nil
}
