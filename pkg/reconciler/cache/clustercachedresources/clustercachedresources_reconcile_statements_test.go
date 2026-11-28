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
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kcp-dev/logicalcluster/v3"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/identity/holders"
)

// statementsFixture is an identity reconciler with the IdentityStatements gate on,
// whose only holders are the resources it is given.
type statementsFixture struct {
	reconciler *identityReconciler
	secrets    map[string]*corev1.Secret
	// unserved are the names of the resources that were stopped and purged.
	unserved   []string
	unserveErr error
}

func newStatementsFixture(t *testing.T, resources ...*cachev1alpha1.ClusterCachedResource) *statementsFixture {
	t.Helper()

	fixture := &statementsFixture{secrets: map[string]*corev1.Secret{}}
	getSecret := func(_ context.Context, _ logicalcluster.Name, namespace, name string) (*corev1.Secret, error) {
		secret, found := fixture.secrets[namespace+"/"+name]
		if !found {
			return nil, apierrors.NewNotFound(corev1.Resource("secrets"), name)
		}
		return secret, nil
	}
	storeSecret := func(_ context.Context, _ logicalcluster.Path, secret *corev1.Secret) error {
		fixture.secrets[secret.Namespace+"/"+secret.Name] = secret
		return nil
	}
	statements, err := identity.NewReconciler(identity.ReconcilerOptions{
		SecretNamespace: "kcp-system",
		GetSecret:       getSecret,
		CreateSecret:    storeSecret,
		UpdateSecret:    storeSecret,
		EnsureNamespace: func(context.Context, logicalcluster.Name) {},
		Holders: func(identityHash string) ([]identity.Published, error) {
			var published []identity.Published
			for _, resource := range resources {
				if resource.Status.IdentityHash == identityHash {
					published = append(published, identity.Publish(holders.ClusterCachedResource{ClusterCachedResource: resource}))
				}
			}
			return published, nil
		},
	})
	require.NoError(t, err)

	fixture.reconciler = &identityReconciler{
		statements: statements,
		unserve: func(_ context.Context, resource *cachev1alpha1.ClusterCachedResource) error {
			fixture.unserved = append(fixture.unserved, resource.Name)
			return fixture.unserveErr
		},
	}
	return fixture
}

func newCachedResource(cluster, name string) *cachev1alpha1.ClusterCachedResource {
	return &cachev1alpha1.ClusterCachedResource{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Annotations: map[string]string{logicalcluster.AnnotationKey: cluster},
		},
	}
}

// reconcileUntil reconciles the resource until the identity reconciler does not ask to come back.
func (fixture *statementsFixture) reconcileUntil(t *testing.T, resource *cachev1alpha1.ClusterCachedResource) reconcileStatus {
	t.Helper()

	const maxPasses = 10
	for range maxPasses {
		before := resource.DeepCopy()
		status, err := fixture.reconciler.reconcile(t.Context(), resource)
		require.NoError(t, err)
		if status != reconcileStatusStopAndRequeue && assert.ObjectsAreEqual(before, resource) {
			return status
		}
	}
	require.FailNow(t, "the identity did not come to rest")
	return reconcileStatusStop
}

// F11: the identity of a ClusterCachedResource is reconciled like the one of an APIExport,
// and a ClusterCachedResource that may not serve its identity replicates nothing.
func TestIdentityReconciler_reconcileStatements(t *testing.T) {
	t.Parallel()

	t.Run("a new resource gets a native identity and goes on", func(t *testing.T) {
		t.Parallel()

		owner := newCachedResource("cluster-a", "owner")
		fixture := newStatementsFixture(t, owner)

		status, err := fixture.reconciler.reconcile(t.Context(), owner)
		require.NoError(t, err)
		assert.Equal(t, reconcileStatusStopAndRequeue, status, "the spec change is recorded first")
		require.NotNil(t, owner.Spec.Identity)
		require.NotNil(t, owner.Spec.Identity.SecretRef)
		assert.Empty(t, owner.Status.IdentityHash)

		assert.Equal(t, reconcileStatusContinue, fixture.reconcileUntil(t, owner))
		require.NotNil(t, owner.Status.Identity)
		assert.Equal(t, identity.NativeHash(owner.Status.Identity.Anchor), owner.Status.IdentityHash)
		assert.True(t, conditions.IsTrue(owner, cachev1alpha1.ClusterCachedResourceIdentityValid))
		assert.Contains(t, fixture.secrets["kcp-system/owner"].Data, identity.SecretKeyMaster)
		assert.Empty(t, fixture.unserved)
	})

	t.Run("a resource that joined by hash and is not named is stopped and purged", func(t *testing.T) {
		t.Parallel()

		owner := newCachedResource("cluster-a", "owner")
		joiner := newCachedResource("cluster-x", "joiner")
		fixture := newStatementsFixture(t, owner, joiner)
		fixture.reconcileUntil(t, owner)

		joiner.Spec.Identity = &cachev1alpha1.Identity{
			HolderSpec: identityv1alpha1.HolderSpec{Hash: owner.Status.IdentityHash},
		}
		assert.Equal(t, reconcileStatusStop, fixture.reconcileUntil(t, joiner), "S1: nothing after the identity runs, no replication is started")
		assert.Equal(t, owner.Status.IdentityHash, joiner.Status.IdentityHash)
		assert.Contains(t, fixture.unserved, "joiner")
		assert.Len(t, fixture.secrets, 1, "a resource that joins by hash gets no secret")

		condition := conditions.Get(joiner, cachev1alpha1.ClusterCachedResourceIdentityValid)
		require.NotNil(t, condition)
		assert.Equal(t, identityv1alpha1.IdentityNotMemberReason, condition.Reason)
	})

	t.Run("a named resource goes on, a removed one is stopped again", func(t *testing.T) {
		t.Parallel()

		owner := newCachedResource("cluster-a", "owner")
		joiner := newCachedResource("cluster-b", "joiner")
		fixture := newStatementsFixture(t, owner, joiner)
		fixture.reconcileUntil(t, owner)
		joiner.Spec.Identity = &cachev1alpha1.Identity{
			HolderSpec: identityv1alpha1.HolderSpec{Hash: owner.Status.IdentityHash},
		}
		fixture.reconcileUntil(t, joiner)

		owner.Spec.Identity.Members = identity.ReferencesToAPI([]identity.HolderReference{
			holders.ClusterCachedResource{ClusterCachedResource: joiner}.Reference(),
		})
		fixture.reconcileUntil(t, owner)
		fixture.unserved = nil
		assert.Equal(t, reconcileStatusContinue, fixture.reconcileUntil(t, joiner), "F4: a named resource replicates")
		assert.Empty(t, fixture.unserved)

		owner.Spec.Identity.Members = nil
		fixture.reconcileUntil(t, owner)
		assert.Equal(t, reconcileStatusStop, fixture.reconcileUntil(t, joiner), "F5: a removed resource stops replicating")
		assert.Contains(t, fixture.unserved, "joiner")
		assert.NotContains(t, fixture.unserved, "owner")
	})

	t.Run("the deletion of a resource that is no member goes on", func(t *testing.T) {
		t.Parallel()

		owner := newCachedResource("cluster-a", "owner")
		joiner := newCachedResource("cluster-x", "joiner")
		fixture := newStatementsFixture(t, owner, joiner)
		fixture.reconcileUntil(t, owner)
		joiner.Spec.Identity = &cachev1alpha1.Identity{
			HolderSpec: identityv1alpha1.HolderSpec{Hash: owner.Status.IdentityHash},
		}
		fixture.reconcileUntil(t, joiner)
		fixture.unserved = nil

		joiner.DeletionTimestamp = new(metav1.Now())
		status, err := fixture.reconciler.reconcile(t.Context(), joiner)
		require.NoError(t, err)
		assert.Equal(t, reconcileStatusContinue, status, "what was replicated is removed by the reconcilers after the identity")
		assert.Empty(t, fixture.unserved)
	})

	t.Run("a failed purge is tried again", func(t *testing.T) {
		t.Parallel()

		owner := newCachedResource("cluster-a", "owner")
		joiner := newCachedResource("cluster-x", "joiner")
		fixture := newStatementsFixture(t, owner, joiner)
		fixture.reconcileUntil(t, owner)
		joiner.Spec.Identity = &cachev1alpha1.Identity{
			HolderSpec: identityv1alpha1.HolderSpec{Hash: owner.Status.IdentityHash},
		}
		fixture.unserveErr = errors.New("cache server unavailable")

		var status reconcileStatus
		var err error
		for range 3 {
			status, err = fixture.reconciler.reconcile(t.Context(), joiner)
		}
		require.ErrorIs(t, err, fixture.unserveErr)
		assert.Equal(t, reconcileStatusStopAndRequeue, status)
	})
}

func TestClusterCachedResourceIdentityValidConditionType(t *testing.T) {
	t.Parallel()

	assert.Equal(t, cachev1alpha1.ClusterCachedResourceIdentityValid, identityv1alpha1.IdentityValid, "the shared reconciler and the ClusterCachedResource API must name the condition alike")
	assert.Equal(t, cachev1alpha1.IdentityVerificationFailedReason, identityv1alpha1.IdentityVerificationFailedReason)
	assert.Equal(t, cachev1alpha1.IdentityGenerationFailedReason, identityv1alpha1.IdentityGenerationFailedReason)
}
