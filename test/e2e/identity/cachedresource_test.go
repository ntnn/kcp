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
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/wait"

	kcpapiextensionsclientset "github.com/kcp-dev/client-go/apiextensions/client"
	"github.com/kcp-dev/logicalcluster/v3"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	"github.com/kcp-dev/sdk/identity"
	kcptesting "github.com/kcp-dev/sdk/testing"
	kcptestinghelpers "github.com/kcp-dev/sdk/testing/helpers"

	"github.com/kcp-dev/kcp/test/e2e/fixtures/wildwest"
	wildwestv1alpha1 "github.com/kcp-dev/kcp/test/e2e/fixtures/wildwest/apis/wildwest/v1alpha1"
	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// sheriffs is the resource the ClusterCachedResources of the tests replicate.
var sheriffs = wildwestv1alpha1.SchemeGroupVersion.WithResource("sheriffs")

// installSheriffs installs the sheriffs CRD into the workspace and creates one sheriff.
func (c clients) installSheriffs(t *testing.T, path logicalcluster.Path, sheriff string) {
	t.Helper()
	crdClient, err := kcpapiextensionsclientset.NewForConfig(c.cfg)
	require.NoError(t, err)
	wildwest.Create(t, path, crdClient.ApiextensionsV1().CustomResourceDefinitions(), metav1.GroupResource(sheriffs.GroupResource()))
	kcptesting.WaitForAPIReady(t, c.kcp.Cluster(path).Discovery(), sheriffs.GroupVersion())

	obj := &unstructured.Unstructured{}
	obj.SetAPIVersion(sheriffs.GroupVersion().String())
	obj.SetKind("Sheriff")
	obj.SetName(sheriff)
	_, err = c.dynamic.Cluster(path).Resource(sheriffs).Create(t.Context(), obj, metav1.CreateOptions{})
	require.NoError(t, err)
}

// createCachedResource creates a ClusterCachedResource for sheriffs.
// mutate changes it before it is created.
func (c clients) createCachedResource(t *testing.T, path logicalcluster.Path, name string, mutate func(*cachev1alpha1.ClusterCachedResource)) {
	t.Helper()
	resource := &cachev1alpha1.ClusterCachedResource{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: cachev1alpha1.ClusterCachedResourceSpec{
			GroupVersionResource: cachev1alpha1.GroupVersionResource(sheriffs),
		},
	}
	if mutate != nil {
		mutate(resource)
	}
	_, err := c.kcp.Cluster(path).CacheV1alpha1().ClusterCachedResources().Create(t.Context(), resource, metav1.CreateOptions{})
	require.NoError(t, err)
}

// cachedResource returns the ClusterCachedResource once check accepts it.
func (c clients) cachedResource(t *testing.T, path logicalcluster.Path, name string, check func(*cachev1alpha1.ClusterCachedResource) (bool, string)) *cachev1alpha1.ClusterCachedResource {
	t.Helper()
	var found *cachev1alpha1.ClusterCachedResource
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		resource, err := c.kcp.Cluster(path).CacheV1alpha1().ClusterCachedResources().Get(t.Context(), name, metav1.GetOptions{})
		if err != nil {
			return false, err.Error()
		}
		found = resource
		return check(resource)
	}, wait.ForeverTestTimeout, pollInterval)
	return found
}

// updateCachedResource changes the ClusterCachedResource, retrying on conflicts.
func (c clients) updateCachedResource(t *testing.T, path logicalcluster.Path, name string, mutate func(*cachev1alpha1.ClusterCachedResource)) {
	t.Helper()
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		resource, err := c.kcp.Cluster(path).CacheV1alpha1().ClusterCachedResources().Get(t.Context(), name, metav1.GetOptions{})
		if err != nil {
			return false, err.Error()
		}
		mutate(resource)
		_, err = c.kcp.Cluster(path).CacheV1alpha1().ClusterCachedResources().Update(t.Context(), resource, metav1.UpdateOptions{})
		return err == nil, fmt.Sprintf("updating ClusterCachedResource: %v", err)
	}, wait.ForeverTestTimeout, pollInterval)
}

// sliceCondition waits until the condition of the ClusterCachedResourceEndpointSlice
// that tells whether its ClusterCachedResource is accepted has the status and reason.
func (c clients) sliceCondition(t *testing.T, path logicalcluster.Path, name string, status corev1.ConditionStatus, reason string) {
	t.Helper()
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		endpoints, err := c.kcp.Cluster(path).CacheV1alpha1().ClusterCachedResourceEndpointSlices().Get(t.Context(), name, metav1.GetOptions{})
		if err != nil {
			return false, err.Error()
		}
		condition := conditions.Get(endpoints, cachev1alpha1.ClusterCachedResourceValid)
		if condition == nil {
			return false, "ClusterCachedResourceValid is not set"
		}
		return condition.Status == status && condition.Reason == reason,
			fmt.Sprintf("ClusterCachedResourceValid is %s with reason %q", condition.Status, condition.Reason)
	}, wait.ForeverTestTimeout, pollInterval)
}

// replicates accepts a ClusterCachedResource that serves its identity and has
// count objects in the cache.
func replicates(count int) func(*cachev1alpha1.ClusterCachedResource) (bool, string) {
	return func(resource *cachev1alpha1.ClusterCachedResource) (bool, string) {
		if !conditions.IsTrue(resource, cachev1alpha1.ClusterCachedResourceIdentityValid) {
			return false, "the identity is not valid"
		}
		if !conditions.IsTrue(resource, cachev1alpha1.ReplicationStarted) {
			return false, "the replication is not started"
		}
		if resource.Status.ResourceCounts == nil || resource.Status.ResourceCounts.Cache != count {
			return false, fmt.Sprintf("resource counts are %+v", resource.Status.ResourceCounts)
		}
		return true, ""
	}
}

// refused accepts a ClusterCachedResource that is no member of the identity it names
// and does not replicate.
func refused(resource *cachev1alpha1.ClusterCachedResource) (bool, string) {
	if reason := conditions.GetReason(resource, cachev1alpha1.ClusterCachedResourceIdentityValid); reason != identityv1alpha1.NotMemberReason {
		return false, fmt.Sprintf("the reason of the identity condition is %q", reason)
	}
	condition := conditions.Get(resource, cachev1alpha1.ReplicationStarted)
	if condition == nil || condition.Status != corev1.ConditionFalse {
		return false, "the replication is not reported as stopped"
	}
	return true, ""
}

// TestClusterCachedResource covers F17, which is F1, F6 and F7 for a ClusterCachedResource,
// and S1 for it: its objects are written into the cache under its identity, so one that
// only names the hash of another replicates nothing and gets no endpoints.
func TestClusterCachedResource(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	c := newClients(t, kcptesting.SharedKcpServer(t))
	owner := c.newWorkspace(t)
	joiner := c.newWorkspace(t)
	c.installSheriffs(t, owner, "pat")
	c.installSheriffs(t, joiner, "wyatt")

	t.Log("F1: a new ClusterCachedResource gets an identity with a log")
	c.createCachedResource(t, owner, "sheriffs", nil)
	first := c.cachedResource(t, owner, "sheriffs", replicates(1))
	hash := first.Status.IdentityHash
	require.NotNil(t, first.Status.Identity)
	require.Len(t, first.Status.Identity.Log, 1)
	state, err := identity.Verify(hash, identity.LogFromStatus(first.Status.Identity), identity.Platform{})
	require.NoError(t, err, "the log in the status verifies against the hash")
	ownerRef := identityv1alpha1.HolderReference{
		Group:    "cache.kcp.io",
		Resource: "clustercachedresources",
		Cluster:  c.clusterName(t, owner),
		Name:     "sheriffs",
	}
	assert.Equal(t, []identity.HolderReference{identity.ReferenceFromAPI(ownerRef)}, state.Members)
	assert.NotContains(t, c.secret(t, owner, "sheriffs").Data, "key", "a native identity has no legacy key")

	t.Log("S1: a ClusterCachedResource that names the hash is no member and replicates nothing")
	c.createCachedResource(t, joiner, "sheriffs", func(resource *cachev1alpha1.ClusterCachedResource) {
		resource.Spec.Identity = &cachev1alpha1.Identity{}
		resource.Spec.Identity.Hash = hash
	})
	joined := c.cachedResource(t, joiner, "sheriffs", refused)
	assert.Empty(t, joined.Status.IdentityHash, "it does not get the hash in its status")
	assert.Nil(t, joined.Status.ResourceCounts, "nothing of it was counted in the cache")

	t.Log("S1: a slice gives it no endpoints")
	_, err = c.kcp.Cluster(joiner).CacheV1alpha1().ClusterCachedResourceEndpointSlices().Create(t.Context(), &cachev1alpha1.ClusterCachedResourceEndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Name: "sheriffs"},
		Spec: cachev1alpha1.ClusterCachedResourceEndpointSliceSpec{
			ClusterCachedResource: cachev1alpha1.ClusterCachedResourceReference{Name: "sheriffs"},
			APIExport:             cachev1alpha1.ExportBindingReference{Name: "sheriffs"},
		},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	c.sliceCondition(t, joiner, "sheriffs", corev1.ConditionFalse, identityv1alpha1.NotMemberReason)
	require.Never(t, func() bool {
		resource, err := c.kcp.Cluster(joiner).CacheV1alpha1().ClusterCachedResources().Get(t.Context(), "sheriffs", metav1.GetOptions{})
		return err == nil && (resource.Status.IdentityHash != "" || conditions.IsTrue(resource, cachev1alpha1.ReplicationStarted))
	}, settleTime, pollInterval, "it stays refused")
	c.cachedResource(t, owner, "sheriffs", replicates(1))

	t.Log("F6: the owner names it, both serve one identity")
	joinerRef := ownerRef
	joinerRef.Cluster = c.clusterName(t, joiner)
	c.updateCachedResource(t, owner, "sheriffs", func(resource *cachev1alpha1.ClusterCachedResource) {
		resource.Spec.Identity.Members = []identityv1alpha1.HolderReference{joinerRef}
	})
	joined = c.cachedResource(t, joiner, "sheriffs", replicates(1))
	assert.Equal(t, hash, joined.Status.IdentityHash)
	require.NotNil(t, joined.Status.Identity)
	require.Len(t, joined.Status.Identity.Log, 2, "naming a member rotates once")
	c.sliceCondition(t, joiner, "sheriffs", corev1.ConditionTrue, "")
	endpoints, err := c.kcp.Cluster(joiner).CacheV1alpha1().ClusterCachedResourceEndpointSlices().Get(t.Context(), "sheriffs", metav1.GetOptions{})
	require.NoError(t, err)
	require.NotNil(t, endpoints.Status.IdentityPin, "the slice pins the log it accepted")
	assert.Equal(t, int64(1), endpoints.Status.IdentityPin.Sequence)
	assert.Equal(t, hash, c.cachedResource(t, owner, "sheriffs", replicates(1)).Status.IdentityHash)

	t.Log("F7: the owner removes it, it stops replicating and loses its endpoints")
	c.updateCachedResource(t, owner, "sheriffs", func(resource *cachev1alpha1.ClusterCachedResource) {
		resource.Spec.Identity.Members = nil
	})
	c.cachedResource(t, joiner, "sheriffs", refused)
	c.sliceCondition(t, joiner, "sheriffs", corev1.ConditionFalse, identityv1alpha1.NotMemberReason)
	removed := c.cachedResource(t, owner, "sheriffs", replicates(1))
	assert.Equal(t, hash, removed.Status.IdentityHash, "the hash is unchanged")
	require.Len(t, removed.Status.Identity.Log, 3)
}
