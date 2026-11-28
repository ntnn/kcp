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
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/indexers"
)

func newExport(cluster, name string) *apisv1alpha2.APIExport {
	return &apisv1alpha2.APIExport{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Annotations: map[string]string{logicalcluster.AnnotationKey: cluster},
		},
	}
}

// newIndexer returns an indexer of objects keyed by cluster and name.
func newIndexer(t *testing.T, indexName string, index cache.IndexFunc, objects ...metav1.Object) cache.Indexer {
	t.Helper()
	indexer := cache.NewIndexer(
		func(obj any) (string, error) {
			object, _ := obj.(metav1.Object)
			return logicalcluster.From(object).String() + "/" + object.GetName(), nil
		},
		cache.Indexers{indexName: index},
	)
	for _, object := range objects {
		require.NoError(t, indexer.Add(object))
	}
	return indexer
}

// newInception returns a signed inception event that names the members.
func newInception(t *testing.T, members ...identity.HolderReference) identity.Event {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	next, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	event, err := identity.Sign(identity.Event{Inception: &identity.Inception{
		Version:        identity.FormatVersion,
		Algorithm:      identity.AlgorithmEd25519SHA256,
		PublicKey:      public,
		NextKeyDigests: []string{identity.KeyDigest(next)},
		Members:        members,
	}}, private)
	require.NoError(t, err)
	return event
}

func TestAPIExports(t *testing.T) {
	t.Parallel()

	withHash := func(export *apisv1alpha2.APIExport, hash, version string) *apisv1alpha2.APIExport {
		export.Status.IdentityHash = hash
		export.ResourceVersion = version
		return export
	}
	local := newIndexer(t, indexers.APIExportByIdentity, indexers.IndexAPIExportByIdentity,
		withHash(newExport("here", "widgets"), "h1", "local"),
		withHash(newExport("here", "other"), "h2", "local"),
	)
	global := newIndexer(t, indexers.APIExportByIdentity, indexers.IndexAPIExportByIdentity,
		withHash(newExport("here", "widgets"), "h1", "replica"),
		withHash(newExport("there", "widgets"), "h1", "replica"),
	)

	holders, err := APIExports(local, global)("h1")
	require.NoError(t, err)
	require.Len(t, holders, 2, "the replica of a local APIExport is not a second holder")

	versions := map[string]string{}
	for _, holder := range holders {
		versions[holder.Reference().Cluster] = holder.Meta().GetResourceVersion()
	}
	assert.Equal(t, map[string]string{
		"here":  "local",
		"there": "replica",
	}, versions, "the local copy is preferred over its replica")

	holders, err = APIExports(local, global)("unknown")
	require.NoError(t, err)
	assert.Empty(t, holders)

	_, err = APIExports(cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{}), global)("h1")
	require.Error(t, err, "an indexer without the identity index is an error")
}

func TestClusterCachedResources(t *testing.T) {
	t.Parallel()

	newResource := func(cluster, name, hash string) *cachev1alpha1.ClusterCachedResource {
		return &cachev1alpha1.ClusterCachedResource{
			ObjectMeta: metav1.ObjectMeta{
				Name:        name,
				Annotations: map[string]string{logicalcluster.AnnotationKey: cluster},
			},
			Status: cachev1alpha1.ClusterCachedResourceStatus{IdentityHash: hash},
		}
	}
	local := newIndexer(t, indexers.ClusterCachedResourceByIdentity, indexers.IndexClusterCachedResourceByIdentity,
		newResource("here", "widgets", "h1"),
	)
	global := newIndexer(t, indexers.ClusterCachedResourceByIdentity, indexers.IndexClusterCachedResourceByIdentity,
		newResource("here", "widgets", "h1"),
		newResource("there", "widgets", "h1"),
		newResource("there", "other", "h2"),
	)

	holders, err := ClusterCachedResources(local, global)("h1")
	require.NoError(t, err)
	references := make([]identity.HolderReference, 0, len(holders))
	for _, holder := range holders {
		references = append(references, holder.Reference())
	}
	assert.ElementsMatch(t, []identity.HolderReference{
		{Group: "cache.kcp.io", Resource: "clustercachedresources", Cluster: "here", Name: "widgets"},
		{Group: "cache.kcp.io", Resource: "clustercachedresources", Cluster: "there", Name: "widgets"},
	}, references)
}

// S1, S21: membership comes from the verified log, not from what an APIExport says of itself.
func TestMembers(t *testing.T) {
	t.Parallel()

	owner := newExport("b-owner", "widgets")
	member := newExport("a-member", "widgets")
	attacker := newExport("attacker", "widgets")
	unrelated := newExport("unrelated", "widgets")

	inception := newInception(t, ForAPIExport(owner).Reference(), ForAPIExport(member).Reference())
	hash, err := identity.Digest(inception)
	require.NoError(t, err)
	log := &identityv1alpha1.HolderStatus{Log: identity.EventsToAPI([]identity.Event{inception})}

	owner.Status.IdentityHash = hash
	owner.Status.Identity = log
	member.Status.IdentityHash = hash
	// The attacker copies the hash and the public log and says of itself that it is valid.
	attacker.Status.IdentityHash = hash
	attacker.Status.Identity = log.DeepCopy()
	conditions.MarkTrue(attacker, apisv1alpha2.APIExportIdentityValid)
	unrelated.Status.IdentityHash = "another"

	exports := []*apisv1alpha2.APIExport{owner, attacker, member, unrelated}
	indexer := newIndexer(t, indexers.APIExportByIdentity, indexers.IndexAPIExportByIdentity, owner, attacker, member, unrelated)
	resolver := identity.NewResolver(nil)
	resolver.Register(APIExports(indexer))

	members, err := Members(resolver, hash, exports)
	require.NoError(t, err)
	assert.Equal(t, []*apisv1alpha2.APIExport{member, owner}, members, "members only, sorted by logical cluster then name")

	for export, expected := range map[*apisv1alpha2.APIExport]bool{
		owner:    true,
		member:   true,
		attacker: false,
		// An identity without a log on any holder works as it does without logs.
		unrelated:                      true,
		newExport("nohash", "widgets"): false,
	} {
		isMember, err := IsMember(resolver, export)
		require.NoError(t, err)
		assert.Equal(t, expected, isMember, "export %s", logicalcluster.From(export))
	}

	t.Run("an identity that does not verify has no members", func(t *testing.T) {
		t.Parallel()
		forged := newExport("forged", "widgets")
		forged.Status.IdentityHash = hash
		forged.Status.Identity = log.DeepCopy()
		forged.Status.Identity.Log[0].Signature = []byte("forged")
		forgedResolver := identity.NewResolver(nil)
		forgedResolver.Register(APIExports(newIndexer(t, indexers.APIExportByIdentity, indexers.IndexAPIExportByIdentity, forged)))

		members, err := Members(forgedResolver, hash, []*apisv1alpha2.APIExport{forged})
		require.NoError(t, err)
		assert.Empty(t, members)
		isMember, err := IsMember(forgedResolver, forged)
		require.NoError(t, err)
		assert.False(t, isMember)
	})

	t.Run("a failed lookup is an error", func(t *testing.T) {
		t.Parallel()
		broken := identity.NewResolver(nil)
		broken.Register(APIExports(cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})))

		_, err := Members(broken, hash, exports)
		require.Error(t, err)
		_, err = IsMember(broken, owner)
		require.Error(t, err)
	})
}
