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
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	"github.com/kcp-dev/sdk/identity"

	"github.com/kcp-dev/kcp/pkg/identity/holder"
	"github.com/kcp-dev/kcp/pkg/indexers"
)

// keyEventFixture is the identity reconciler of a ClusterCachedResource with the key
// event log the KeyEventIdentities feature gate enables, over secrets kept in memory.
type keyEventFixture struct {
	reconciler *identityReconciler
	secrets    map[string]*corev1.Secret
	created    []string
	stopped    []string
}

func newKeyEventFixture(t *testing.T, resources ...*cachev1alpha1.ClusterCachedResource) *keyEventFixture {
	t.Helper()

	fixture := &keyEventFixture{secrets: map[string]*corev1.Secret{}}
	indexer := cache.NewIndexer(
		func(obj any) (string, error) {
			resource, _ := obj.(*cachev1alpha1.ClusterCachedResource)
			return logicalcluster.From(resource).String() + "/" + resource.Name, nil
		},
		cache.Indexers{indexers.ClusterCachedResourceByIdentity: indexers.IndexClusterCachedResourceByIdentity},
	)
	for _, resource := range resources {
		require.NoError(t, indexer.Add(resource))
	}
	resolver := identity.NewResolver(nil)
	resolver.Register(holder.ClusterCachedResources(indexer))

	getSecret := func(_ context.Context, cluster logicalcluster.Name, namespace, name string) (*corev1.Secret, error) {
		secret, found := fixture.secrets[cluster.String()+"/"+namespace+"/"+name]
		if !found {
			return nil, apierrors.NewNotFound(corev1.Resource("secrets"), name)
		}
		return secret, nil
	}
	keyEventLog, err := identity.NewReconciler(identity.ReconcilerOptions{
		GetSecret: getSecret,
		UpdateSecret: func(_ context.Context, cluster logicalcluster.Path, secret *corev1.Secret) error {
			fixture.secrets[cluster.String()+"/"+secret.Namespace+"/"+secret.Name] = secret.DeepCopy()
			return nil
		},
		Resolver: resolver,
	})
	require.NoError(t, err)

	fixture.reconciler = &identityReconciler{
		ensureSecretNamespaceExists: func(context.Context, logicalcluster.Name, string) {},
		getSecret:                   getSecret,
		createIdentitySecret: func(_ context.Context, cluster logicalcluster.Path, namespace, name string) error {
			fixture.created = append(fixture.created, name)
			fixture.secrets[cluster.String()+"/"+namespace+"/"+name] = identity.NewSecret(namespace, name)
			return nil
		},
		secretNamespace: "kcp-system",
		keyEventLog:     keyEventLog,
		stopReplication: func(resource *cachev1alpha1.ClusterCachedResource) {
			fixture.stopped = append(fixture.stopped, resource.Name)
		},
	}
	return fixture
}

func newResource(cluster, name string) *cachev1alpha1.ClusterCachedResource {
	return &cachev1alpha1.ClusterCachedResource{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Annotations: map[string]string{logicalcluster.AnnotationKey: cluster},
		},
	}
}

// F17: with the gate a new ClusterCachedResource gets a native identity, as an APIExport does.
func TestReconcileIdentity_keyEventIdentities(t *testing.T) {
	t.Parallel()

	resource := newResource("provider", "widgets")
	fixture := newKeyEventFixture(t, resource)

	status, err := fixture.reconciler.reconcile(t.Context(), resource)
	require.NoError(t, err)
	assert.Equal(t, reconcileStatusStopAndRequeue, status, "the secret reference is committed before the status")
	require.Equal(t, []string{"widgets"}, fixture.created)
	assert.NotContains(t, fixture.secrets["provider/kcp-system/widgets"].Data, apisv1alpha1.SecretKeyAPIExportIdentity)

	status, err = fixture.reconciler.reconcile(t.Context(), resource)
	require.NoError(t, err)
	assert.Equal(t, reconcileStatusContinue, status, "a resource that serves its identity is replicated")
	require.NotNil(t, resource.Status.Identity)
	require.Len(t, resource.Status.Identity.Log, 1)
	digest, err := identity.Digest(identity.LogFromStatus(resource.Status.Identity).Events[0])
	require.NoError(t, err)
	assert.Equal(t, digest, resource.Status.IdentityHash, "the hash is the digest of the inception event")
	assert.True(t, conditions.IsTrue(resource, cachev1alpha1.ClusterCachedResourceIdentityValid))
	assert.Empty(t, fixture.stopped)

	state, err := identity.Verify(resource.Status.IdentityHash, identity.LogFromStatus(resource.Status.Identity), identity.Platform{})
	require.NoError(t, err)
	assert.Equal(t, []identity.HolderReference{{
		Group:    "cache.kcp.io",
		Resource: "clustercachedresources",
		Cluster:  "provider",
		Name:     "widgets",
	}}, state.Members, "the log names the resource by its own kind")
}

// S1: the objects of a resource are written into the cache under its identity. A resource
// that names the hash of somebody else replicates nothing.
func TestReconcileIdentity_notMember(t *testing.T) {
	t.Parallel()

	owner := newResource("provider", "widgets")
	fixture := newKeyEventFixture(t, owner)
	_, err := fixture.reconciler.reconcile(t.Context(), owner)
	require.NoError(t, err)
	_, err = fixture.reconciler.reconcile(t.Context(), owner)
	require.NoError(t, err)

	attacker := newResource("attacker", "widgets")
	attacker.Spec.Identity = &cachev1alpha1.Identity{}
	attacker.Spec.Identity.Hash = owner.Status.IdentityHash
	_, err = fixture.reconciler.reconcile(t.Context(), attacker)
	require.NoError(t, err)

	status, err := fixture.reconciler.reconcile(t.Context(), attacker)
	require.NoError(t, err)
	assert.Equal(t, reconcileStatusStop, status, "the reconcilers that replicate do not run")
	assert.Equal(t, []string{"widgets"}, fixture.stopped, "a running replication is stopped")
	assert.Empty(t, attacker.Status.IdentityHash)
	assert.Equal(t, identityv1alpha1.NotMemberReason, conditions.GetReason(attacker, cachev1alpha1.ClusterCachedResourceIdentityValid))
}

// A finalizer change is metadata. It must not be committed together with a status change,
// and a resource that is being deleted still gets its handover finalizer released.
func TestReconcileIdentity_finalizer(t *testing.T) {
	t.Parallel()

	resource := newResource("provider", "widgets")
	fixture := newKeyEventFixture(t, resource)
	_, err := fixture.reconciler.reconcile(t.Context(), resource)
	require.NoError(t, err)
	_, err = fixture.reconciler.reconcile(t.Context(), resource)
	require.NoError(t, err)

	resource.Finalizers = []string{identityv1alpha1.HandoverFinalizer}
	before := resource.Status.DeepCopy()
	status, err := fixture.reconciler.reconcile(t.Context(), resource)
	require.NoError(t, err)
	assert.Equal(t, reconcileStatusStopAndRequeue, status)
	assert.Empty(t, resource.Finalizers, "a handover finalizer without a handover is removed")
	assert.Equal(t, before, &resource.Status, "the status is untouched in the pass that changes the finalizers")

	now := metav1.Now()
	resource.DeletionTimestamp = &now
	resource.Finalizers = []string{identityv1alpha1.HandoverFinalizer, cachev1alpha1.ClusterCachedResourceFinalizer}
	status, err = fixture.reconciler.reconcile(t.Context(), resource)
	require.NoError(t, err)
	assert.Equal(t, reconcileStatusStopAndRequeue, status)
	assert.Equal(t, []string{cachev1alpha1.ClusterCachedResourceFinalizer}, resource.Finalizers,
		"the handover finalizer of a resource that is being deleted is released")

	status, err = fixture.reconciler.reconcile(t.Context(), resource)
	require.NoError(t, err)
	assert.Equal(t, reconcileStatusContinue, status, "the deletion goes on")
}

func TestIndexByIdentityInterest(t *testing.T) {
	t.Parallel()

	joining := newResource("provider", "joining")
	joining.Spec.Identity = &cachev1alpha1.Identity{}
	joining.Spec.Identity.Hash = "joined"
	holding := newResource("provider", "holding")
	holding.Status.IdentityHash = "held"

	cases := map[string]struct {
		obj      any
		expected []string
		wantErr  bool
	}{
		"neither holding nor joining": {
			obj:      newResource("provider", "widgets"),
			expected: []string{},
		},
		"holding": {
			obj:      holding,
			expected: []string{"held"},
		},
		"joining": {
			obj:      joining,
			expected: []string{"joined"},
		},
		"object of another kind": {
			obj:      &corev1.Secret{},
			expected: []string{},
			wantErr:  true,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			hashes, err := indexByIdentityInterest(cas.obj)
			if cas.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, cas.expected, hashes)
		})
	}
}
