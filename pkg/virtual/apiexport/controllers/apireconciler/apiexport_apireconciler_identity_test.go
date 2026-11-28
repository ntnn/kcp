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

package apireconciler

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	"github.com/kcp-dev/virtual-workspace-framework/pkg/dynamic/apidefinition"
	dynamiccontext "github.com/kcp-dev/virtual-workspace-framework/pkg/dynamic/context"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/identity/holder"
	"github.com/kcp-dev/kcp/pkg/indexers"
)

// identityFixture is an identity with two members and an APIExport
// that claims the hash without being a member.
type identityFixture struct {
	hash     string
	owner    *apisv1alpha2.APIExport
	member   *apisv1alpha2.APIExport
	attacker *apisv1alpha2.APIExport
	indexer  cache.Indexer
	resolver *identity.Resolver
}

func newIdentityFixture(t *testing.T) identityFixture {
	t.Helper()

	newExport := func(cluster, name string) *apisv1alpha2.APIExport {
		return &apisv1alpha2.APIExport{
			ObjectMeta: metav1.ObjectMeta{
				Name:        name,
				Annotations: map[string]string{logicalcluster.AnnotationKey: cluster},
			},
		}
	}
	fixture := identityFixture{
		owner:    newExport("b-owner", "a-export"),
		member:   newExport("a-member", "z-export"),
		attacker: newExport("0-attacker", "a-export"),
	}

	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	next, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	inception, err := identity.Sign(identity.Event{Inception: &identity.Inception{
		Version:        identity.FormatVersion,
		Algorithm:      identity.AlgorithmEd25519SHA256,
		PublicKey:      public,
		NextKeyDigests: []string{identity.KeyDigest(next)},
		Members: []identity.HolderReference{
			holder.ForAPIExport(fixture.owner).Reference(),
			holder.ForAPIExport(fixture.member).Reference(),
		},
	}}, private)
	require.NoError(t, err)
	fixture.hash, err = identity.Digest(inception)
	require.NoError(t, err)

	log := &identityv1alpha1.HolderStatus{Log: identity.EventsToAPI([]identity.Event{inception})}
	fixture.indexer = cache.NewIndexer(
		func(obj any) (string, error) {
			export, _ := obj.(*apisv1alpha2.APIExport)
			return logicalcluster.From(export).String() + "/" + export.Name, nil
		},
		cache.Indexers{indexers.APIExportByIdentity: indexers.IndexAPIExportByIdentity},
	)
	for _, export := range []*apisv1alpha2.APIExport{fixture.owner, fixture.member, fixture.attacker} {
		export.Status.IdentityHash = fixture.hash
		export.Status.Identity = log.DeepCopy()
		require.NoError(t, fixture.indexer.Add(export))
	}
	// S21: what an APIExport says of itself is no proof.
	conditions.MarkTrue(fixture.attacker, apisv1alpha2.APIExportIdentityValid)

	fixture.resolver = identity.NewResolver(nil)
	fixture.resolver.Register(holder.APIExports(fixture.indexer))
	return fixture
}

func TestAPIReconciler_servesIdentity(t *testing.T) {
	t.Parallel()

	fixture := newIdentityFixture(t)
	withResolver := &APIReconciler{identityResolver: fixture.resolver}
	withoutResolver := &APIReconciler{}

	cases := map[string]struct {
		reconciler *APIReconciler
		export     *apisv1alpha2.APIExport
		expected   bool
	}{
		"a member": {
			reconciler: withResolver,
			export:     fixture.member,
			expected:   true,
		},
		// S1
		"an export that claims the hash without being a member": {
			reconciler: withResolver,
			export:     fixture.attacker,
		},
		"an export without an identity hash": {
			reconciler: withResolver,
			export:     &apisv1alpha2.APIExport{},
		},
		"no export": {
			reconciler: withResolver,
		},
		"without the gate the hash in the status is all there is": {
			reconciler: withoutResolver,
			export:     fixture.attacker,
			expected:   true,
		},
		"without the gate an export without an identity hash is not served": {
			reconciler: withoutResolver,
			export:     &apisv1alpha2.APIExport{},
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			serves, err := cas.reconciler.servesIdentity(cas.export)
			require.NoError(t, err)
			assert.Equal(t, cas.expected, serves)
		})
	}
}

func TestAPIReconciler_exportsForIdentity(t *testing.T) {
	t.Parallel()

	fixture := newIdentityFixture(t)

	withResolver := &APIReconciler{
		apiExportIndexer: fixture.indexer,
		identityResolver: fixture.resolver,
	}
	members, err := withResolver.exportsForIdentity(fixture.hash)
	require.NoError(t, err)
	assert.Equal(t, []*apisv1alpha2.APIExport{fixture.member, fixture.owner}, members,
		"only members, sorted by logical cluster then name")

	// The order used to compare name and cluster with &&, which is no order:
	// a-export in b-owner and z-export in a-member compared as equal.
	withoutResolver := &APIReconciler{apiExportIndexer: fixture.indexer}
	all, err := withoutResolver.exportsForIdentity(fixture.hash)
	require.NoError(t, err)
	assert.Equal(t, []*apisv1alpha2.APIExport{fixture.attacker, fixture.member, fixture.owner}, all,
		"without the gate every export with the hash, sorted by logical cluster then name")

	none, err := withResolver.exportsForIdentity("unknown")
	require.NoError(t, err)
	assert.Empty(t, none)
}

// F7, S4: the virtual workspace of an APIExport that is no member serves nothing.
func TestAPIReconciler_reconcile_notMember(t *testing.T) {
	t.Parallel()

	fixture := newIdentityFixture(t)
	key := dynamiccontext.APIDomainKey("0-attacker/a-export")
	reconciler := &APIReconciler{
		apiExportIndexer: fixture.indexer,
		identityResolver: fixture.resolver,
		apiSets: map[dynamiccontext.APIDomainKey]apidefinition.APIDefinitionSet{
			key: {},
		},
	}

	require.NoError(t, reconciler.reconcile(t.Context(), fixture.attacker, key))
	assert.NotContains(t, reconciler.apiSets, key, "the APIs of an APIExport that is no member are removed")

	require.NoError(t, reconciler.reconcile(t.Context(), fixture.attacker, key))
	assert.Empty(t, reconciler.apiSets)
}
