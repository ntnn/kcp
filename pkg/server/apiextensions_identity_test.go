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

package server

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/tools/cache"

	kcpcache "github.com/kcp-dev/apimachinery/v2/pkg/cache"
	kcpapiextensionsv1listers "github.com/kcp-dev/client-go/apiextensions/listers/apiextensions/v1"
	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	apisv1alpha2listers "github.com/kcp-dev/sdk/client/listers/apis/v1alpha2"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/identity/holders"
	"github.com/kcp-dev/kcp/pkg/indexers"
	"github.com/kcp-dev/kcp/pkg/reconciler/apis/apibinding"
	kcpfilters "github.com/kcp-dev/kcp/pkg/server/filters"
)

// boundIdentityFixture is a lister over two consumer workspaces that bound sheriffs of one identity,
// each from another APIExport.
type boundIdentityFixture struct {
	lister *apiBindingAwareCRDClusterLister
	// serving says which APIExports may serve the identity, by their reference.
	serving map[identity.HolderReference]error
	// ownerPin is the pin the last check of the owner's export was made with.
	ownerPin *identity.Pin
}

const (
	boundIdentityHash = "identity-hash"
	boundCRDName      = "sheriffs.wildwest.dev"
)

func newBoundIdentityFixture(t *testing.T) *boundIdentityFixture {
	t.Helper()

	crdIndexer := cache.NewIndexer(kcpcache.MetaClusterNamespaceKeyFunc, cache.Indexers{
		kcpcache.ClusterIndexName: kcpcache.ClusterIndexFunc,
		byGroupResourceName:       indexCRDByGroupResourceName,
	})
	bindingIndexer := cache.NewIndexer(kcpcache.MetaClusterNamespaceKeyFunc, cache.Indexers{
		kcpcache.ClusterIndexName:                     kcpcache.ClusterIndexFunc,
		indexers.APIBindingByIdentityAndGroupResource: indexers.IndexAPIBindingByIdentityGroupResource,
	})

	for _, schemaUID := range []string{"schema-of-owner", "schema-of-intruder"} {
		require.NoError(t, crdIndexer.Add(&apiextensionsv1.CustomResourceDefinition{
			ObjectMeta: metav1.ObjectMeta{
				Name:        schemaUID,
				Annotations: map[string]string{logicalcluster.AnnotationKey: apibinding.SystemBoundCRDsClusterName.String()},
			},
			Spec: apiextensionsv1.CustomResourceDefinitionSpec{
				Group: "wildwest.dev",
				Names: apiextensionsv1.CustomResourceDefinitionNames{Plural: "sheriffs"},
			},
		}))
	}

	binding := func(consumer, exportCluster, schemaUID string) *apisv1alpha2.APIBinding {
		return &apisv1alpha2.APIBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "sheriffs",
				Annotations: map[string]string{logicalcluster.AnnotationKey: consumer},
			},
			Spec: apisv1alpha2.APIBindingSpec{
				Reference: apisv1alpha2.BindingReference{
					Export: &apisv1alpha2.ExportBindingReference{
						Path: exportCluster,
						Name: "sheriffs",
					},
				},
			},
			Status: apisv1alpha2.APIBindingStatus{
				APIExportClusterName: exportCluster,
				BoundResources: []apisv1alpha2.BoundAPIResource{{
					Group:    "wildwest.dev",
					Resource: "sheriffs",
					Schema: apisv1alpha2.BoundAPIResourceSchema{
						Name:         "today.sheriffs.wildwest.dev",
						UID:          schemaUID,
						IdentityHash: boundIdentityHash,
					},
					StorageVersions: []string{"v1"},
					IdentityPin: &identityv1alpha1.Pin{
						Anchor:     []byte("anchor"),
						Generation: 3,
					},
				}},
			},
		}
	}
	// The binding to the intruder comes first in the index, as its consumer sorts first.
	require.NoError(t, bindingIndexer.Add(binding("consumer-a", "intruder", "schema-of-intruder")))
	require.NoError(t, bindingIndexer.Add(binding("consumer-b", "owner", "schema-of-owner")))

	fixture := &boundIdentityFixture{serving: map[identity.HolderReference]error{}}
	fixture.lister = &apiBindingAwareCRDClusterLister{
		crdLister:         kcpapiextensionsv1listers.NewCustomResourceDefinitionClusterLister(crdIndexer),
		crdIndexer:        crdIndexer,
		apiBindingLister:  apisv1alpha2listers.NewAPIBindingClusterLister(bindingIndexer),
		apiBindingIndexer: bindingIndexer,
		checkIdentity: func(identityHash string, reference identity.HolderReference, pin *identity.Pin) error {
			require.Equal(t, boundIdentityHash, identityHash)
			if reference.Cluster == "owner" {
				fixture.ownerPin = pin
			}
			return fixture.serving[reference]
		},
	}
	return fixture
}

// deleteBinding marks the binding of the consumer as being deleted.
func (fixture *boundIdentityFixture) deleteBinding(t *testing.T, consumer string) {
	t.Helper()

	binding, err := fixture.lister.apiBindingLister.Cluster(logicalcluster.Name(consumer)).Get("sheriffs")
	require.NoError(t, err)
	deleting := binding.DeepCopy()
	deleting.DeletionTimestamp = new(metav1.Now())
	require.NoError(t, fixture.lister.apiBindingIndexer.Update(deleting))
}

// A resource that was bound from an APIExport that may not serve the identity must not be served:
// its objects would be among the objects of the identity.
func TestAPIBindingAwareCRDLister_boundIdentity(t *testing.T) {
	t.Parallel()

	owner := holders.APIExportReference("owner", "sheriffs")
	intruder := holders.APIExportReference("intruder", "sheriffs")
	notMember := identity.ErrNotMember

	names := func(crds []*apiextensionsv1.CustomResourceDefinition) []string {
		names := make([]string, 0, len(crds))
		for _, crd := range crds {
			names = append(names, crd.Name)
		}
		return names
	}

	t.Run("List leaves out the resource of an export that may not serve the identity", func(t *testing.T) {
		t.Parallel()

		fixture := newBoundIdentityFixture(t)
		fixture.serving[intruder] = notMember

		crds, err := fixture.lister.Cluster("consumer-a").List(t.Context(), labels.Everything())
		require.NoError(t, err)
		assert.Empty(t, crds)

		crds, err = fixture.lister.Cluster("consumer-b").List(t.Context(), labels.Everything())
		require.NoError(t, err)
		assert.Equal(t, []string{"schema-of-owner"}, names(crds), "the consumer of the export that may serve keeps its resource")
	})

	t.Run("List leaves out the resource while the identity cannot be resolved", func(t *testing.T) {
		t.Parallel()

		fixture := newBoundIdentityFixture(t)
		fixture.serving[owner] = identity.ErrNotSynced

		crds, err := fixture.lister.Cluster("consumer-b").List(t.Context(), labels.Everything())
		require.NoError(t, err)
		assert.Empty(t, crds)
	})

	t.Run("Get answers unavailable, not gone", func(t *testing.T) {
		t.Parallel()

		fixture := newBoundIdentityFixture(t)
		fixture.serving[intruder] = notMember

		_, err := fixture.lister.Cluster("consumer-a").Get(t.Context(), boundCRDName)
		require.Error(t, err)
		assert.True(t, apierrors.IsServiceUnavailable(err), "a client must not conclude that the objects are gone: %v", err)
		assert.False(t, apierrors.IsNotFound(err))

		crd, err := fixture.lister.Cluster("consumer-b").Get(t.Context(), boundCRDName)
		require.NoError(t, err)
		assert.Equal(t, "schema-of-owner", crd.Name)
		assert.Equal(t, boundIdentityHash, crd.Annotations[apisv1alpha1.AnnotationAPIIdentityKey])
	})

	t.Run("a wildcard request for the identity takes its schema from an export that may serve it", func(t *testing.T) {
		t.Parallel()

		fixture := newBoundIdentityFixture(t)
		fixture.serving[intruder] = notMember
		ctx := kcpfilters.WithIdentity(t.Context(), boundIdentityHash)

		crd, err := fixture.lister.Cluster("*").Get(ctx, boundCRDName)
		require.NoError(t, err)
		assert.Equal(t, "schema-of-owner", crd.Name, "the schema of the intruder must not shape the objects of the identity")
	})

	t.Run("a wildcard request for the identity is unavailable while an export cannot be judged", func(t *testing.T) {
		t.Parallel()

		fixture := newBoundIdentityFixture(t)
		fixture.serving[intruder] = notMember
		fixture.serving[owner] = errors.New("holders cannot be listed")
		ctx := kcpfilters.WithIdentity(t.Context(), boundIdentityHash)

		_, err := fixture.lister.Cluster("*").Get(ctx, boundCRDName)
		require.Error(t, err)
		assert.True(t, apierrors.IsServiceUnavailable(err))
	})

	t.Run("a wildcard request for the identity finds nothing when every export is no member", func(t *testing.T) {
		t.Parallel()

		fixture := newBoundIdentityFixture(t)
		fixture.serving[intruder] = notMember
		fixture.serving[owner] = notMember
		ctx := kcpfilters.WithIdentity(t.Context(), boundIdentityHash)

		_, err := fixture.lister.Cluster("*").Get(ctx, boundCRDName)
		require.Error(t, err)
		assert.True(t, apierrors.IsNotFound(err), "as on a shard where nothing was bound for the identity: %v", err)
	})

	t.Run("a binding that is being deleted is served for deletion whatever its export is", func(t *testing.T) {
		t.Parallel()

		fixture := newBoundIdentityFixture(t)
		fixture.serving[intruder] = notMember
		fixture.deleteBinding(t, "consumer-a")

		crd, err := fixture.lister.Cluster("consumer-a").Get(t.Context(), boundCRDName)
		require.NoError(t, err, "the objects of a deleted binding must be removable")
		assert.NotNil(t, crd.DeletionTimestamp, "the resource is served as terminating, nothing can be created")

		crds, err := fixture.lister.Cluster("consumer-a").List(t.Context(), labels.Everything())
		require.NoError(t, err)
		assert.Equal(t, []string{"schema-of-intruder"}, names(crds))
	})

	t.Run("a binding that is being deleted does not give the identity its schema", func(t *testing.T) {
		t.Parallel()

		fixture := newBoundIdentityFixture(t)
		fixture.serving[intruder] = notMember
		fixture.deleteBinding(t, "consumer-a")
		ctx := kcpfilters.WithIdentity(t.Context(), boundIdentityHash)

		crd, err := fixture.lister.Cluster("*").Get(ctx, boundCRDName)
		require.NoError(t, err)
		assert.Equal(t, "schema-of-owner", crd.Name)
	})

	t.Run("the pin of the bound resource is checked", func(t *testing.T) {
		t.Parallel()

		fixture := newBoundIdentityFixture(t)
		fixture.serving[owner] = identity.ErrPinned

		_, err := fixture.lister.Cluster("consumer-b").Get(t.Context(), boundCRDName)
		require.Error(t, err)
		assert.True(t, apierrors.IsServiceUnavailable(err), "S10: a state the binding did not accept is not served: %v", err)
		require.NotNil(t, fixture.ownerPin)
		assert.Equal(t, identity.Pin{Anchor: []byte("anchor"), Generation: 3}, *fixture.ownerPin)

		ctx := kcpfilters.WithIdentity(t.Context(), boundIdentityHash)
		crd, err := fixture.lister.Cluster("*").Get(ctx, boundCRDName)
		require.NoError(t, err)
		assert.Equal(t, "schema-of-intruder", crd.Name, "the other binding gives the identity its schema")
	})

	t.Run("every export may serve", func(t *testing.T) {
		t.Parallel()

		fixture := newBoundIdentityFixture(t)

		crd, err := fixture.lister.Cluster("consumer-a").Get(t.Context(), boundCRDName)
		require.NoError(t, err)
		assert.Equal(t, "schema-of-intruder", crd.Name)
	})
}
