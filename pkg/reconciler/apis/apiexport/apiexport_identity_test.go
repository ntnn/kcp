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
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/indexers"
)

// identityFixture is a controller with the identity reconciler the
// KeyEventIdentities feature gate enables, over secrets kept in memory.
type identityFixture struct {
	controller *controller
	secrets    map[string]*corev1.Secret
	created    []*corev1.Secret
}

func newIdentityFixture(t *testing.T, exports ...*apisv1alpha2.APIExport) *identityFixture {
	t.Helper()

	fixture := &identityFixture{secrets: map[string]*corev1.Secret{}}
	local := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{
		indexers.APIExportByIdentity: indexers.IndexAPIExportByIdentity,
	})
	global := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{
		indexers.APIExportByIdentity: indexers.IndexAPIExportByIdentity,
	})
	for _, export := range exports {
		require.NoError(t, local.Add(export))
	}
	resolver := identity.NewResolver(nil)
	resolver.Register(HolderLookup(local, global))

	getSecret := func(_ context.Context, _ logicalcluster.Name, namespace, name string) (*corev1.Secret, error) {
		secret, found := fixture.secrets[namespace+"/"+name]
		if !found {
			return nil, apierrors.NewNotFound(corev1.Resource("secrets"), name)
		}
		return secret, nil
	}
	reconciler, err := identity.NewReconciler(identity.ReconcilerOptions{
		GetSecret: getSecret,
		UpdateSecret: func(_ context.Context, _ logicalcluster.Path, secret *corev1.Secret) error {
			fixture.secrets[secret.Namespace+"/"+secret.Name] = secret.DeepCopy()
			return nil
		},
		Resolver: resolver,
	})
	require.NoError(t, err)

	fixture.controller = &controller{
		queue: workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]()),
		getNamespace: func(logicalcluster.Name, string) (*corev1.Namespace, error) {
			return &corev1.Namespace{}, nil
		},
		secretNamespace: "kcp-system",
		getSecret:       getSecret,
		createSecret: func(_ context.Context, _ logicalcluster.Path, secret *corev1.Secret) error {
			fixture.created = append(fixture.created, secret)
			fixture.secrets[secret.Namespace+"/"+secret.Name] = secret.DeepCopy()
			return nil
		},
		getAPIExportEndpointSlice: func(logicalcluster.Name, string) (*apisv1alpha1.APIExportEndpointSlice, error) {
			return &apisv1alpha1.APIExportEndpointSlice{}, nil
		},
		listShards: func() ([]*corev1alpha1.Shard, error) {
			return nil, nil
		},
		identityReconciler: reconciler,
	}
	t.Cleanup(fixture.controller.queue.ShutDown)
	return fixture
}

func newExport(cluster, name string) *apisv1alpha2.APIExport {
	return &apisv1alpha2.APIExport{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Annotations: map[string]string{logicalcluster.AnnotationKey: cluster},
		},
	}
}

// With the gate on a new APIExport gets a secret without a legacy key and a native identity.
func TestReconcile_keyEventIdentities(t *testing.T) {
	t.Parallel()

	export := newExport("provider", "widgets")
	fixture := newIdentityFixture(t, export)

	require.NoError(t, fixture.controller.reconcile(t.Context(), export))
	require.Len(t, fixture.created, 1)
	assert.NotContains(t, fixture.created[0].Data, apisv1alpha1.SecretKeyAPIExportIdentity)
	assert.NotContains(t, fixture.created[0].StringData, apisv1alpha1.SecretKeyAPIExportIdentity,
		"a native identity has no legacy key")
	require.NotNil(t, export.Spec.Identity.SecretRef)
	assert.Empty(t, export.Status.IdentityHash, "the spec change is committed before the status")

	require.NoError(t, fixture.controller.reconcile(t.Context(), export))
	require.NotNil(t, export.Status.Identity)
	require.Len(t, export.Status.Identity.Log, 1)
	log := identity.LogFromStatus(export.Status.Identity)
	digest, err := identity.Digest(log.Events[0])
	require.NoError(t, err)
	assert.Equal(t, digest, export.Status.IdentityHash, "the hash is the digest of the inception event")
	assert.True(t, conditions.IsTrue(export, apisv1alpha2.APIExportIdentityValid))
	assert.Equal(t, identityv1alpha1.LogStatusNative, export.Status.Identity.LogStatus)
}

// A finalizer change is metadata. It must not be committed together with a status change.
func TestReconcile_keyEventIdentitiesFinalizer(t *testing.T) {
	t.Parallel()

	export := newExport("provider", "widgets")
	fixture := newIdentityFixture(t, export)
	require.NoError(t, fixture.controller.reconcile(t.Context(), export))
	require.NoError(t, fixture.controller.reconcile(t.Context(), export))

	// A stale handover finalizer is removed: nothing is handed over.
	export.Finalizers = []string{identityv1alpha1.HandoverFinalizer}
	export.Annotations[identityv1alpha1.RotateAnnotation] = "0"
	before := export.Status.DeepCopy()

	require.NoError(t, fixture.controller.reconcile(t.Context(), export))
	assert.Empty(t, export.Finalizers)
	assert.Equal(t, before, &export.Status, "the status is untouched in the pass that changes the finalizers")

	require.NoError(t, fixture.controller.reconcile(t.Context(), export))
	assert.Len(t, export.Status.Identity.Log, 2, "the next pass rotates")
}

// F5: without the gate the identity is the hash of the legacy key and a log is left untouched.
func TestReconcile_withoutKeyEventIdentities(t *testing.T) {
	t.Parallel()

	export := newExport("provider", "widgets")
	export.Spec.Identity = &apisv1alpha2.Identity{
		SecretRef: &corev1.SecretReference{
			Namespace: "kcp-system",
			Name:      "widgets",
		},
	}
	stored := &identityv1alpha1.HolderStatus{
		Log:       []identityv1alpha1.Event{{Signature: []byte("left as it is")}},
		LogStatus: identityv1alpha1.LogStatusUnverified,
	}
	export.Status.Identity = stored.DeepCopy()

	fixture := newIdentityFixture(t, export)
	fixture.controller.identityReconciler = nil
	fixture.secrets["kcp-system/widgets"] = &corev1.Secret{
		Data: map[string][]byte{apisv1alpha1.SecretKeyAPIExportIdentity: []byte("legacy key")},
	}

	require.NoError(t, fixture.controller.reconcile(t.Context(), export))
	hash, err := identity.IdentityHash(fixture.secrets["kcp-system/widgets"])
	require.NoError(t, err)
	assert.Equal(t, hash, export.Status.IdentityHash)
	assert.True(t, conditions.IsTrue(export, apisv1alpha2.APIExportIdentityValid))
	assert.Equal(t, stored, export.Status.Identity, "a holder with a log is left untouched")
	assert.Len(t, fixture.secrets["kcp-system/widgets"].Data, 1, "no key is added to the secret")

	t.Run("a native identity is not valid without the gate", func(t *testing.T) {
		t.Parallel()
		native := newExport("provider", "native")
		native.Spec.Identity = &apisv1alpha2.Identity{
			SecretRef: &corev1.SecretReference{
				Namespace: "kcp-system",
				Name:      "native",
			},
		}
		gateOff := newIdentityFixture(t, native)
		gateOff.controller.identityReconciler = nil
		gateOff.secrets["kcp-system/native"] = identity.NewSecret("kcp-system", "native")

		require.NoError(t, gateOff.controller.reconcile(t.Context(), native))
		assert.True(t, conditions.IsFalse(native, apisv1alpha2.APIExportIdentityValid))
		assert.Empty(t, native.Status.IdentityHash)
	})
}

func TestHolderLookup(t *testing.T) {
	t.Parallel()

	newIndexer := func(exports ...*apisv1alpha2.APIExport) cache.Indexer {
		indexer := cache.NewIndexer(
			func(obj any) (string, error) {
				export, _ := obj.(*apisv1alpha2.APIExport)
				return logicalcluster.From(export).String() + "/" + export.Name, nil
			},
			cache.Indexers{indexers.APIExportByIdentity: indexers.IndexAPIExportByIdentity},
		)
		for _, export := range exports {
			require.NoError(t, indexer.Add(export))
		}
		return indexer
	}
	withHash := func(export *apisv1alpha2.APIExport, hash, version string) *apisv1alpha2.APIExport {
		export.Status.IdentityHash = hash
		export.ResourceVersion = version
		return export
	}

	local := newIndexer(
		withHash(newExport("here", "widgets"), "h1", "local"),
		withHash(newExport("here", "other"), "h2", "local"),
	)
	global := newIndexer(
		withHash(newExport("here", "widgets"), "h1", "replica"),
		withHash(newExport("there", "widgets"), "h1", "replica"),
	)

	holders, err := HolderLookup(local, global)("h1")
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

	holders, err = HolderLookup(local, global)("unknown")
	require.NoError(t, err)
	assert.Empty(t, holders)

	_, err = HolderLookup(cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{}), global)("h1")
	require.Error(t, err, "an indexer without the identity index is an error")
}

func TestIndexByIdentityInterest(t *testing.T) {
	t.Parallel()

	joining := newExport("provider", "joining")
	joining.Spec.Identity = &apisv1alpha2.Identity{}
	joining.Spec.Identity.Hash = "joined"
	both := newExport("provider", "both")
	both.Spec.Identity = &apisv1alpha2.Identity{}
	both.Spec.Identity.Hash = "held"
	both.Status.IdentityHash = "held"
	holding := newExport("provider", "holding")
	holding.Status.IdentityHash = "held"

	cases := map[string]struct {
		obj      any
		expected []string
		wantErr  bool
	}{
		"neither holding nor joining": {
			obj:      newExport("provider", "widgets"),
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
		"joined": {
			obj:      both,
			expected: []string{"held"},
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

func TestEnqueueIdentityHolders(t *testing.T) {
	t.Parallel()

	changed := newExport("there", "widgets")
	changed.Status.IdentityHash = "held"
	sibling := newExport("here", "widgets")
	sibling.Status.IdentityHash = "held"
	joining := newExport("here", "joining")

	fixture := newIdentityFixture(t)
	fixture.controller.listAPIExportsForIdentity = func(hash string) ([]*apisv1alpha2.APIExport, error) {
		require.Equal(t, "held", hash)
		return []*apisv1alpha2.APIExport{changed, sibling, joining}, nil
	}

	fixture.controller.enqueueIdentityHolders(changed)
	require.Equal(t, 2, fixture.controller.queue.Len(), "every other holder of the identity is enqueued, the changed one is not")

	queued := map[string]bool{}
	for range 2 {
		key, _ := fixture.controller.queue.Get()
		queued[key] = true
		fixture.controller.queue.Done(key)
	}
	assert.Equal(t, map[string]bool{
		"here|widgets": true,
		"here|joining": true,
	}, queued)
}
