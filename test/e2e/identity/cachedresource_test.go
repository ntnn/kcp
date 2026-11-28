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
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/rest"

	kcpapiextensionsclientset "github.com/kcp-dev/client-go/apiextensions/client"
	kcpdynamic "github.com/kcp-dev/client-go/dynamic"
	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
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

// cachedSheriffsExport is the name of the APIExport that serves the cached sheriffs.
const cachedSheriffsExport = "cached-sheriffs"

// createCachedSheriffsExport creates an APIExport that serves the sheriffs of the ClusterCachedResource
// of the workspace, and the ClusterCachedResourceEndpointSlice between the two.
func (c clients) createCachedSheriffsExport(t *testing.T, path logicalcluster.Path) {
	t.Helper()

	gr := metav1.GroupResource(wildwestv1alpha1.SchemeGroupVersion.WithResource("sheriffs").GroupResource())
	sheriffsSchema, err := apisv1alpha1.CRDToAPIResourceSchema(wildwest.CRD(t, gr), "today")
	require.NoError(t, err)
	_, err = c.kcp.Cluster(path).ApisV1alpha1().APIResourceSchemas().Create(t.Context(), sheriffsSchema, metav1.CreateOptions{})
	require.NoError(t, err, "creating APIResourceSchema %s|%s", path, sheriffsSchema.Name)

	_, err = c.kcp.Cluster(path).ApisV1alpha2().APIExports().Create(t.Context(), &apisv1alpha2.APIExport{
		ObjectMeta: metav1.ObjectMeta{Name: cachedSheriffsExport},
		Spec: apisv1alpha2.APIExportSpec{
			Resources: []apisv1alpha2.ResourceSchema{{
				Group:  gr.Group,
				Name:   gr.Resource,
				Schema: sheriffsSchema.Name,
				Storage: apisv1alpha2.ResourceSchemaStorage{
					Virtual: &apisv1alpha2.ResourceSchemaStorageVirtual{
						Reference: corev1.TypedLocalObjectReference{
							APIGroup: new(cachev1alpha1.SchemeGroupVersion.Group),
							Kind:     "ClusterCachedResourceEndpointSlice",
							Name:     cachedSheriffs,
						},
					},
				},
			}},
		},
	}, metav1.CreateOptions{})
	require.NoError(t, err, "creating APIExport %s|%s", path, cachedSheriffsExport)

	_, err = c.kcp.Cluster(path).CacheV1alpha1().ClusterCachedResourceEndpointSlices().Create(t.Context(), &cachev1alpha1.ClusterCachedResourceEndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Name: cachedSheriffs},
		Spec: cachev1alpha1.ClusterCachedResourceEndpointSliceSpec{
			ClusterCachedResource: cachev1alpha1.ClusterCachedResourceReference{Name: cachedSheriffs},
			APIExport:             cachev1alpha1.ExportBindingReference{Name: cachedSheriffsExport},
		},
	}, metav1.CreateOptions{})
	require.NoError(t, err, "creating ClusterCachedResourceEndpointSlice %s|%s", path, cachedSheriffs)
}

// eventuallyEndpointSlice waits until the ClusterCachedResourceEndpointSlice passes the check and returns it.
func (c clients) eventuallyEndpointSlice(t *testing.T, path logicalcluster.Path, check func(*cachev1alpha1.ClusterCachedResourceEndpointSlice) (bool, string)) *cachev1alpha1.ClusterCachedResourceEndpointSlice {
	t.Helper()

	var endpointSlice *cachev1alpha1.ClusterCachedResourceEndpointSlice
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		var err error
		endpointSlice, err = c.kcp.Cluster(path).CacheV1alpha1().ClusterCachedResourceEndpointSlices().Get(t.Context(), cachedSheriffs, metav1.GetOptions{})
		if err != nil {
			return false, err.Error()
		}
		return check(endpointSlice)
	}, wait.ForeverTestTimeout, 100*time.Millisecond, "ClusterCachedResourceEndpointSlice %s|%s", path, cachedSheriffs)
	return endpointSlice
}

// sliceServes is a check that the endpoint slice accepted the identity of its ClusterCachedResource.
// It has endpoints only on the shards with a consumer.
func sliceServes(endpointSlice *cachev1alpha1.ClusterCachedResourceEndpointSlice) (bool, string) {
	return conditions.IsTrue(endpointSlice, cachev1alpha1.ClusterCachedResourceValid) &&
		conditions.IsTrue(endpointSlice, cachev1alpha1.APIExportValid), fmt.Sprintf("conditions: %v", endpointSlice.Status.Conditions)
}

// sliceRefuses is a check that the endpoint slice does not serve its ClusterCachedResource for the reason.
func sliceRefuses(reason string) func(*cachev1alpha1.ClusterCachedResourceEndpointSlice) (bool, string) {
	return func(endpointSlice *cachev1alpha1.ClusterCachedResourceEndpointSlice) (bool, string) {
		condition := conditions.Get(endpointSlice, cachev1alpha1.ClusterCachedResourceValid)
		state := fmt.Sprintf("ClusterCachedResourceValid: %v, endpoints: %d", condition, len(endpointSlice.Status.ClusterCachedResourceEndpoints))
		return condition != nil && condition.Status == corev1.ConditionFalse && condition.Reason == reason &&
			len(endpointSlice.Status.ClusterCachedResourceEndpoints) == 0, state
	}
}

// cachedSheriffNames lists the names of the cached sheriffs a consumer workspace sees.
func cachedSheriffNames(ctx context.Context, cfg *rest.Config, path logicalcluster.Path) ([]string, error) {
	dynamicClient, err := kcpdynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	list, err := dynamicClient.Cluster(path).Resource(wildwestv1alpha1.SchemeGroupVersion.WithResource("sheriffs")).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(list.Items))
	for _, item := range list.Items {
		names = append(names, item.GetName())
	}
	return names, nil
}

// S1, S10 for cached resources: what a ClusterCachedResource replicates is served through an endpoint slice
// only while the ClusterCachedResource may serve its identity, and the slice pins the identity it accepted.
func TestClusterCachedResourceEndpointSliceIdentity(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	server := kcptesting.SharedKcpServer(t)
	cfg := server.BaseConfig(t)
	c := newClients(t, cfg)

	orgPath, _ := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path(), kcptesting.WithType(core.RootCluster.Path(), "organization"))
	ownerPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	joinerPath, joinerWorkspace := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	consumerPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath)

	c.createCachedSheriffs(t, cfg, ownerPath, nil)
	owner := c.eventuallyCachedResource(t, ownerPath, replicating(true, ""))
	identityHash := owner.Status.IdentityHash

	t.Log("A ClusterCachedResource that joined by hash and is not named is not served through an endpoint slice")
	c.createCachedSheriffs(t, cfg, joinerPath, &cachev1alpha1.Identity{
		HolderSpec: identityv1alpha1.HolderSpec{Hash: identityHash},
	})
	c.eventuallyCachedResource(t, joinerPath, replicating(false, identityv1alpha1.IdentityNotMemberReason))
	c.createCachedSheriffsExport(t, joinerPath)
	refused := c.eventuallyEndpointSlice(t, joinerPath, sliceRefuses(identityv1alpha1.IdentityNotServedReason))
	assert.Empty(t, refused.Status.IdentityHash, "nothing is pinned before the identity is accepted")
	assert.Nil(t, refused.Status.IdentityPin)

	dynamicClient, err := kcpdynamic.NewForConfig(cfg)
	require.NoError(t, err)
	_, err = dynamicClient.Cluster(joinerPath).Resource(wildwestv1alpha1.SchemeGroupVersion.WithResource("sheriffs")).Create(t.Context(), &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": wildwestv1alpha1.SchemeGroupVersion.String(),
			"kind":       "Sheriff",
			"metadata":   map[string]any{"name": "wyatt"},
		},
	}, metav1.CreateOptions{})
	require.NoError(t, err)

	t.Log("The owner names it: the endpoint slice pins the identity and a consumer sees the cached sheriffs")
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
	serving := c.eventuallyEndpointSlice(t, joinerPath, sliceServes)
	assert.Equal(t, identityHash, serving.Status.IdentityHash)
	require.NotNil(t, serving.Status.IdentityPin)
	assert.Equal(t, int64(1), serving.Status.IdentityPin.Generation, "the statement that names the joiner is the first of the identity")

	c.bind(t, joinerPath, cachedSheriffsExport, consumerPath)
	c.eventuallyBinding(t, consumerPath, cachedSheriffsExport, bound)
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		names, err := cachedSheriffNames(t.Context(), cfg, consumerPath)
		if err != nil {
			return false, err.Error()
		}
		return containsAll(names, "wyatt"), joinNames(names)
	}, wait.ForeverTestTimeout, 100*time.Millisecond, "the consumer sees the cached sheriff")

	t.Log("The owner removes it: the endpoint slice stops serving and keeps its pin, the consumer sees nothing")
	_, err = c.kcp.Cluster(ownerPath).CacheV1alpha1().ClusterCachedResources().Patch(t.Context(), cachedSheriffs, types.MergePatchType,
		[]byte(`{"spec":{"identity":{"members":null}}}`), metav1.PatchOptions{})
	require.NoError(t, err)
	stopped := c.eventuallyEndpointSlice(t, joinerPath, sliceRefuses(identityv1alpha1.IdentityNotServedReason))
	assert.Equal(t, identityHash, stopped.Status.IdentityHash)
	assert.Equal(t, serving.Status.IdentityPin, stopped.Status.IdentityPin)
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		names, err := cachedSheriffNames(t.Context(), cfg, consumerPath)
		if err != nil {
			return true, ""
		}
		return len(names) == 0, joinNames(names)
	}, wait.ForeverTestTimeout, 100*time.Millisecond, "the consumer must not see the cached sheriff any more")
}
