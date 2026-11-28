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
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/workqueue"

	kcpcache "github.com/kcp-dev/apimachinery/v2/pkg/cache"
	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	kcpfake "github.com/kcp-dev/sdk/client/clientset/versioned/cluster/fake"
	kcpinformers "github.com/kcp-dev/sdk/client/informers/externalversions"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/indexers"
)

const (
	eventuallyTimeout = 10 * time.Second
	eventuallyTick    = 10 * time.Millisecond
)

// identityController returns a controller with the IdentityStatements gate on,
// whose secrets are kept in the returned map and whose only holders are the given exports.
func identityController(t *testing.T, exports ...*apisv1alpha2.APIExport) (*controller, map[string]*corev1.Secret) {
	t.Helper()

	secrets := map[string]*corev1.Secret{}
	c := &controller{
		queue:              workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[string]()),
		secretNamespace:    "kcp-system",
		identityStatements: func() bool { return true },
		getNamespace: func(logicalcluster.Name, string) (*corev1.Namespace, error) {
			return &corev1.Namespace{}, nil
		},
		getSecret: func(_ context.Context, _ logicalcluster.Name, namespace, name string) (*corev1.Secret, error) {
			secret, found := secrets[namespace+"/"+name]
			if !found {
				return nil, apierrors.NewNotFound(corev1.Resource("secrets"), name)
			}
			return secret, nil
		},
		createSecret: func(_ context.Context, _ logicalcluster.Path, secret *corev1.Secret) error {
			secrets[secret.Namespace+"/"+secret.Name] = secret
			return nil
		},
		updateSecret: func(_ context.Context, _ logicalcluster.Path, secret *corev1.Secret) error {
			secrets[secret.Namespace+"/"+secret.Name] = secret
			return nil
		},
		getAPIExportEndpointSlice: func(logicalcluster.Name, string) (*apisv1alpha1.APIExportEndpointSlice, error) {
			return &apisv1alpha1.APIExportEndpointSlice{}, nil
		},
	}
	t.Cleanup(c.queue.ShutDown)

	reconciler, err := identity.NewReconciler(identity.ReconcilerOptions{
		SecretNamespace: c.secretNamespace,
		GetSecret:       c.getSecret,
		CreateSecret:    c.createSecret,
		UpdateSecret:    c.updateSecret,
		EnsureNamespace: c.ensureSecretNamespaceExists,
		Holders: func(identityHash string) ([]identity.Published, error) {
			var published []identity.Published
			for _, export := range exports {
				if export.Status.IdentityHash == identityHash {
					published = append(published, identity.Publish(Holder{APIExport: export}))
				}
			}
			return published, nil
		},
	})
	require.NoError(t, err)
	c.identityReconciler = reconciler
	return c, secrets
}

func newIdentityExport(cluster, name string) *apisv1alpha2.APIExport {
	return &apisv1alpha2.APIExport{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
			Annotations: map[string]string{
				logicalcluster.AnnotationKey:                      cluster,
				apisv1alpha2.APIExportEndpointSliceSkipAnnotation: "true",
			},
		},
	}
}

func TestController_reconcile_identityStatements(t *testing.T) {
	t.Parallel()

	// F3
	t.Run("a new export gets a native identity over two passes", func(t *testing.T) {
		t.Parallel()

		export := newIdentityExport("cluster-a", "export")
		c, secrets := identityController(t, export)

		require.NoError(t, c.reconcile(t.Context(), export))
		require.NotNil(t, export.Spec.Identity)
		require.NotNil(t, export.Spec.Identity.SecretRef, "the first pass points the export at its new secret")
		assert.Empty(t, export.Status.IdentityHash, "spec and status are not changed in one pass")
		assert.Empty(t, export.Status.Conditions)

		require.NoError(t, c.reconcile(t.Context(), export))
		require.NotNil(t, export.Status.Identity)
		assert.Equal(t, identity.NativeHash(export.Status.Identity.Anchor), export.Status.IdentityHash, "the hash is the digest of the master public key")
		assert.True(t, conditions.IsTrue(export, apisv1alpha2.APIExportIdentityValid))
		assert.True(t, conditions.IsTrue(export, identityv1alpha1.IdentityAnchorVerified))

		secret := secrets["kcp-system/export"]
		require.NotNil(t, secret)
		assert.Contains(t, secret.Data, identity.SecretKeyMaster)
		assert.NotContains(t, secret.Data, apisv1alpha1.SecretKeyAPIExportIdentity)
	})

	// F1
	t.Run("an export that existed before keeps its hash and reports the anchor as unverified", func(t *testing.T) {
		t.Parallel()

		export := newIdentityExport("cluster-a", "export")
		export.Spec.Identity = &apisv1alpha2.Identity{
			SecretRef: &corev1.SecretReference{
				Namespace: "kcp-system",
				Name:      "export",
			},
		}
		c, secrets := identityController(t, export)
		secrets["kcp-system/export"] = &corev1.Secret{
			Data: map[string][]byte{apisv1alpha1.SecretKeyAPIExportIdentity: []byte("legacy-key")},
		}
		legacyHash, err := identity.IdentityHash(secrets["kcp-system/export"])
		require.NoError(t, err)
		export.Status.IdentityHash = legacyHash

		require.NoError(t, c.reconcile(t.Context(), export))

		assert.Equal(t, legacyHash, export.Status.IdentityHash)
		require.NotNil(t, export.Status.Identity)
		assert.NotEmpty(t, export.Status.Identity.Anchor)
		assert.NotNil(t, export.Status.Identity.PossessionProof)
		assert.Nil(t, export.Status.Identity.Current, "no statement is written")
		assert.True(t, conditions.IsTrue(export, apisv1alpha2.APIExportIdentityValid))
		assert.True(t, conditions.IsFalse(export, identityv1alpha1.IdentityAnchorVerified))
	})

	// F2
	t.Run("with the gate off status.identity is left alone", func(t *testing.T) {
		t.Parallel()

		export := newIdentityExport("cluster-a", "export")
		export.Spec.Identity = &apisv1alpha2.Identity{
			SecretRef: &corev1.SecretReference{
				Namespace: "kcp-system",
				Name:      "export",
			},
		}
		stored := &identityv1alpha1.HolderStatus{Anchor: []byte("anchor")}
		export.Status.Identity = stored.DeepCopy()

		c, secrets := identityController(t, export)
		c.identityStatements = func() bool { return false }
		secrets["kcp-system/export"] = &corev1.Secret{
			Data: map[string][]byte{apisv1alpha1.SecretKeyAPIExportIdentity: []byte("legacy-key")},
		}

		require.NoError(t, c.reconcile(t.Context(), export))

		assert.Equal(t, stored, export.Status.Identity)
		assert.NotEmpty(t, export.Status.IdentityHash)
		assert.True(t, conditions.IsTrue(export, apisv1alpha2.APIExportIdentityValid))
		assert.Nil(t, conditions.Get(export, identityv1alpha1.IdentityAnchorVerified))
	})

	t.Run("an export joins an identity by hash and is no member", func(t *testing.T) {
		t.Parallel()

		owner := newIdentityExport("cluster-a", "owner")
		joiner := newIdentityExport("cluster-x", "joiner")
		c, secrets := identityController(t, owner, joiner)
		require.NoError(t, c.reconcile(t.Context(), owner))
		require.NoError(t, c.reconcile(t.Context(), owner))

		joiner.Spec.Identity = &apisv1alpha2.Identity{
			HolderSpec: identityv1alpha1.HolderSpec{Hash: owner.Status.IdentityHash},
		}
		require.NoError(t, c.reconcile(t.Context(), joiner))

		assert.Equal(t, owner.Status.IdentityHash, joiner.Status.IdentityHash)
		assert.Len(t, secrets, 1, "a joiner gets no secret")
		condition := conditions.Get(joiner, apisv1alpha2.APIExportIdentityValid)
		require.NotNil(t, condition)
		assert.Equal(t, identityv1alpha1.IdentityNotMemberReason, condition.Reason)
	})
}

func TestIdentityValidConditionType(t *testing.T) {
	t.Parallel()

	assert.Equal(t, apisv1alpha2.APIExportIdentityValid, identityv1alpha1.IdentityValid, "the shared reconciler and the APIExport API must name the condition alike")
	assert.Equal(t, apisv1alpha2.IdentityVerificationFailedReason, identityv1alpha1.IdentityVerificationFailedReason)
	assert.Equal(t, apisv1alpha2.IdentityGenerationFailedReason, identityv1alpha1.IdentityGenerationFailedReason)
}

func TestRegisterHolders(t *testing.T) {
	t.Parallel()

	owner := newIdentityExport("cluster-a", "owner")
	owner.Status.IdentityHash = "abc"
	replicated := newIdentityExport("cluster-b", "replicated")
	replicated.Status.IdentityHash = "abc"
	other := newIdentityExport("cluster-c", "other")
	other.Status.IdentityHash = "def"

	local := kcpinformers.NewSharedInformerFactory(kcpfake.NewClientset(owner, other), 0)
	global := kcpinformers.NewSharedInformerFactory(kcpfake.NewClientset(owner, replicated), 0)
	localExports := local.Apis().V1alpha2().APIExports()
	globalExports := global.Apis().V1alpha2().APIExports()

	resolver := identity.NewResolver(nil)
	// The two informers announce changes from two goroutines.
	var mu sync.Mutex
	var changed []string
	resolver.Subscribe(func(identityHash string) {
		mu.Lock()
		defer mu.Unlock()
		changed = append(changed, identityHash)
	})
	announced := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(changed)
	}
	RegisterHolders(resolver, localExports, globalExports)

	_, err := resolver.Holders("abc")
	require.ErrorIs(t, err, identity.ErrNotSynced, "holders are not listed before both informers are synced")

	local.Start(t.Context().Done())
	global.Start(t.Context().Done())
	local.WaitForCacheSync(t.Context().Done())
	global.WaitForCacheSync(t.Context().Done())

	holders, err := resolver.Holders("abc")
	require.NoError(t, err)
	require.Len(t, holders, 2, "the export on this shard is listed once although the cache server has it too")
	assert.Equal(t, "cluster-a", holders[0].Reference.Cluster)
	assert.Equal(t, "cluster-b", holders[1].Reference.Cluster)
	assert.Equal(t, "apiexports", holders[0].Reference.Resource)
	assert.Equal(t, "apis.kcp.io", holders[0].Reference.Group)

	assert.Eventually(t, func() bool {
		return len(announced()) >= 4
	}, eventuallyTimeout, eventuallyTick, "every export of both informers is announced")
	assert.Contains(t, announced(), "abc")
	assert.Contains(t, announced(), "def")

	exports, err := indexers.ByIndex[*apisv1alpha2.APIExport](localExports.Informer().GetIndexer(), indexers.APIExportByIdentity, "abc")
	require.NoError(t, err)
	assert.Len(t, exports, 1)
}

func TestController_enqueueIdentity(t *testing.T) {
	t.Parallel()

	c, _ := identityController(t)
	first := newIdentityExport("cluster-a", "first")
	second := newIdentityExport("cluster-b", "second")

	c.enqueueIdentity(func() ([]*apisv1alpha2.APIExport, error) {
		return []*apisv1alpha2.APIExport{first, second}, nil
	})

	require.Equal(t, 2, c.queue.Len())
	key, _ := c.queue.Get()
	assert.Equal(t, kcpcache.ToClusterAwareKey("cluster-a", "", "first"), key)
}
