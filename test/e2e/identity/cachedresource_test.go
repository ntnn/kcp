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

package identity

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/rest"

	kcpapiextensionsclientset "github.com/kcp-dev/client-go/apiextensions/client"
	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
	"github.com/kcp-dev/sdk/apis/core"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	kcptesting "github.com/kcp-dev/sdk/testing"
	kcptestinghelpers "github.com/kcp-dev/sdk/testing/helpers"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/identity/holders"
	"github.com/kcp-dev/kcp/test/e2e/fixtures/wildwest"
	wildwestv1alpha1 "github.com/kcp-dev/kcp/test/e2e/fixtures/wildwest/apis/wildwest/v1alpha1"
	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// cachedSheriffs is the name of the ClusterCachedResources of the tests.
const cachedSheriffs = "sheriffs.wildwest.dev"

// createCachedSheriffs installs the sheriffs CRD in the workspace and creates a ClusterCachedResource for it.
func (c clients) createCachedSheriffs(t *testing.T, cfg *rest.Config, path logicalcluster.Path, resourceIdentity *cachev1alpha1.Identity) {
	t.Helper()

	gvr := wildwestv1alpha1.SchemeGroupVersion.WithResource("sheriffs")
	crdClient, err := kcpapiextensionsclientset.NewForConfig(cfg)
	require.NoError(t, err)
	wildwest.Create(t, path, crdClient.ApiextensionsV1().CustomResourceDefinitions(), metav1.GroupResource(gvr.GroupResource()))
	kcptesting.WaitForAPIReady(t, c.kcp.Cluster(path).Discovery(), gvr.GroupVersion())

	_, err = c.kcp.Cluster(path).CacheV1alpha1().ClusterCachedResources().Create(t.Context(), &cachev1alpha1.ClusterCachedResource{
		ObjectMeta: metav1.ObjectMeta{Name: cachedSheriffs},
		Spec: cachev1alpha1.ClusterCachedResourceSpec{
			GroupVersionResource: cachev1alpha1.GroupVersionResource(gvr),
			Identity:             resourceIdentity,
		},
	}, metav1.CreateOptions{})
	require.NoError(t, err, "creating ClusterCachedResource %s|%s", path, cachedSheriffs)
}

// eventuallyCachedResource waits until the ClusterCachedResource passes the check and returns it.
func (c clients) eventuallyCachedResource(t *testing.T, path logicalcluster.Path, check func(*cachev1alpha1.ClusterCachedResource) (bool, string)) *cachev1alpha1.ClusterCachedResource {
	t.Helper()

	var resource *cachev1alpha1.ClusterCachedResource
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		var err error
		resource, err = c.kcp.Cluster(path).CacheV1alpha1().ClusterCachedResources().Get(t.Context(), cachedSheriffs, metav1.GetOptions{})
		if err != nil {
			return false, err.Error()
		}
		return check(resource)
	}, wait.ForeverTestTimeout, 100*time.Millisecond, "ClusterCachedResource %s|%s", path, cachedSheriffs)
	return resource
}

// replicating returns a check that the ClusterCachedResource may serve its identity and replicates, or neither.
func replicating(want bool, reason string) func(*cachev1alpha1.ClusterCachedResource) (bool, string) {
	return func(resource *cachev1alpha1.ClusterCachedResource) (bool, string) {
		valid := conditions.Get(resource, cachev1alpha1.ClusterCachedResourceIdentityValid)
		if valid == nil {
			return false, "no IdentityValid condition"
		}
		started := conditions.IsTrue(resource, cachev1alpha1.ReplicationStarted)
		state := fmt.Sprintf("IdentityValid=%s reason=%q ReplicationStarted=%t", valid.Status, valid.Reason, started)
		if want {
			return valid.Status == corev1.ConditionTrue && started, state
		}
		return valid.Status == corev1.ConditionFalse && valid.Reason == reason && !started, state
	}
}

// F11, S1, S2: the identity of a ClusterCachedResource behaves like the one of an APIExport.
// A resource that joins by hash replicates only while the owner names it.
func TestClusterCachedResourceIdentity(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	server := kcptesting.SharedKcpServer(t)
	cfg := server.BaseConfig(t)
	c := newClients(t, cfg)

	orgPath, _ := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path(), kcptesting.WithType(core.RootCluster.Path(), "organization"))
	ownerPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	joinerPath, joinerWorkspace := kcptesting.NewWorkspaceFixture(t, server, orgPath)

	// F3
	t.Log("A new ClusterCachedResource gets a native identity and replicates")
	c.createCachedSheriffs(t, cfg, ownerPath, nil)
	owner := c.eventuallyCachedResource(t, ownerPath, replicating(true, ""))
	require.NotNil(t, owner.Status.Identity)
	assert.Equal(t, identity.NativeHash(owner.Status.Identity.Anchor), owner.Status.IdentityHash, "the hash is the digest of the master public key")
	assert.NotNil(t, owner.Status.Identity.PossessionProof)
	assert.True(t, conditions.IsTrue(owner, identityv1alpha1.IdentityAnchorVerified))
	secret, err := c.kube.Cluster(ownerPath).CoreV1().Secrets(secretNamespace).Get(t.Context(), cachedSheriffs, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Contains(t, secret.Data, identity.SecretKeyMaster)
	assert.NotContains(t, secret.Data, apisv1alpha1.SecretKeyAPIExportIdentity)

	// S2
	t.Log("The status of a ClusterCachedResource cannot be written by a user")
	copied := owner.DeepCopy()
	copied.Status.IdentityHash = "0000000000000000000000000000000000000000000000000000000000000000"
	_, err = c.kcp.Cluster(ownerPath).CacheV1alpha1().ClusterCachedResources().UpdateStatus(t.Context(), copied, metav1.UpdateOptions{})
	require.True(t, apierrors.IsForbidden(err), "a user must not write what a holder publishes about its identity: %v", err)

	// S1
	t.Log("A second ClusterCachedResource joins the identity by hash: it is no member and does not replicate")
	c.createCachedSheriffs(t, cfg, joinerPath, &cachev1alpha1.Identity{
		HolderSpec: identityv1alpha1.HolderSpec{Hash: owner.Status.IdentityHash},
	})
	joiner := c.eventuallyCachedResource(t, joinerPath, replicating(false, identityv1alpha1.IdentityNotMemberReason))
	assert.Equal(t, owner.Status.IdentityHash, joiner.Status.IdentityHash)

	// F4
	t.Log("The owner names the joiner: it replicates, without a secret of its own")
	named := holders.ClusterCachedResourceReference(logicalcluster.Name(joinerWorkspace.Spec.Cluster), cachedSheriffs)
	patch, err := json.Marshal(map[string]any{
		"spec": map[string]any{
			"identity": map[string]any{
				"members": identity.ReferencesToAPI([]identity.HolderReference{named}),
			},
		},
	})
	require.NoError(t, err)
	_, err = c.kcp.Cluster(ownerPath).CacheV1alpha1().ClusterCachedResources().Patch(t.Context(), cachedSheriffs, types.MergePatchType, patch, metav1.PatchOptions{})
	require.NoError(t, err)
	joiner = c.eventuallyCachedResource(t, joinerPath, replicating(true, ""))
	require.NotNil(t, joiner.Spec.Identity)
	assert.Nil(t, joiner.Spec.Identity.SecretRef, "a holder that joins by hash has no secret")
	_, err = c.kube.Cluster(joinerPath).CoreV1().Secrets(secretNamespace).Get(t.Context(), cachedSheriffs, metav1.GetOptions{})
	assert.True(t, apierrors.IsNotFound(err), "no secret is created for a holder that joins by hash: %v", err)
	c.eventuallyCachedResource(t, ownerPath, replicating(true, ""))

	// F5
	t.Log("The owner removes the joiner: it stops replicating, the owner goes on")
	_, err = c.kcp.Cluster(ownerPath).CacheV1alpha1().ClusterCachedResources().Patch(t.Context(), cachedSheriffs, types.MergePatchType,
		[]byte(`{"spec":{"identity":{"members":null}}}`), metav1.PatchOptions{})
	require.NoError(t, err)
	c.eventuallyCachedResource(t, joinerPath, replicating(false, identityv1alpha1.IdentityNotMemberReason))
	owner = c.eventuallyCachedResource(t, ownerPath, replicating(true, ""))
	assert.Equal(t, int64(2), owner.Status.Identity.Current.Generation)
}

// S2: the status of an APIExport cannot be written by a user either.
func TestHolderStatusIsNotWritable(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	server := kcptesting.SharedKcpServer(t)
	c := newClients(t, server.BaseConfig(t))
	orgPath, _ := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path(), kcptesting.WithType(core.RootCluster.Path(), "organization"))
	victimPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	attackerPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath)

	c.createExport(t, victimPath, "victim", nil)
	victim := c.eventuallyExport(t, victimPath, "victim", identityValid)

	t.Log("An attacker copies the public state of the victim into the status of an export of its own")
	c.createExport(t, attackerPath, "attacker", nil)
	attacker := c.eventuallyExport(t, attackerPath, "attacker", identityValid)
	attacker.Status.IdentityHash = victim.Status.IdentityHash
	attacker.Status.Identity = victim.Status.Identity.DeepCopy()
	_, err := c.kcp.Cluster(attackerPath).ApisV1alpha2().APIExports().UpdateStatus(t.Context(), attacker, metav1.UpdateOptions{})
	require.True(t, apierrors.IsForbidden(err), "a user must not write what a holder publishes about its identity: %v", err)

	unchanged := c.eventuallyExport(t, attackerPath, "attacker", identityValid)
	assert.NotEqual(t, victim.Status.IdentityHash, unchanged.Status.IdentityHash)
}
