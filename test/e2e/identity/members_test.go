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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	"github.com/kcp-dev/sdk/apis/core"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	kcptesting "github.com/kcp-dev/sdk/testing"
	kcptestinghelpers "github.com/kcp-dev/sdk/testing/helpers"

	"github.com/kcp-dev/kcp/pkg/identity/holders"
	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// membersPatch returns a merge patch that sets spec.identity.members of an APIExport.
func membersPatch(t *testing.T, members ...identityv1alpha1.HolderReference) string {
	t.Helper()

	patch, err := json.Marshal(map[string]any{
		"spec": map[string]any{
			"identity": map[string]any{
				"members": members,
			},
		},
	})
	require.NoError(t, err)
	return string(patch)
}

// exportReference returns the API form of the location of an APIExport.
func exportReference(cluster logicalcluster.Name, name string) identityv1alpha1.HolderReference {
	reference := holders.APIExportReference(cluster, name)
	return identityv1alpha1.HolderReference{
		Group:    reference.Group,
		Resource: reference.Resource,
		Cluster:  reference.Cluster,
		Name:     reference.Name,
	}
}

// S1, F4, F5: an APIExport that joins an identity by hash serves nothing until the owner names it,
// serves the identity while it is named, without a secret of its own, and stops when it is removed.
func TestNamedHolder(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	server := kcptesting.SharedKcpServer(t)
	cfg := server.BaseConfig(t)
	c := newClients(t, cfg)
	group := framework.UniqueGroup(".sheriffs.identity.dev")

	orgPath, _ := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path(), kcptesting.WithType(core.RootCluster.Path(), "organization"))
	ownerPath, ownerWorkspace := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	joinerPath, joinerWorkspace := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	ownerConsumerPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	joinerConsumerPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	ownerCluster, joinerCluster := ownerWorkspace.Spec.Cluster, joinerWorkspace.Spec.Cluster

	t.Log("The owner creates the identity, a consumer binds to it")
	c.createSheriffsExport(t, ownerPath, group, nil)
	owner := c.eventuallyExport(t, ownerPath, group, identityValid)
	hash := owner.Status.IdentityHash
	c.bind(t, ownerPath, group, ownerConsumerPath)
	c.eventuallyBinding(t, ownerConsumerPath, group, bound)
	createSheriff(t, cfg, ownerConsumerPath, group, "of-owner")

	// S1
	t.Log("A second export joins the identity by hash: it is no member")
	c.createSheriffsExport(t, joinerPath, group, &apisv1alpha2.Identity{
		HolderSpec: identityv1alpha1.HolderSpec{Hash: hash},
	})
	joiner := c.eventuallyExport(t, joinerPath, group, identityIs(corev1.ConditionFalse, identityv1alpha1.IdentityNotMemberReason))
	require.Equal(t, hash, joiner.Status.IdentityHash)

	t.Log("A binding to the joiner is not bound and its resource is not served")
	c.bind(t, joinerPath, group, joinerConsumerPath)
	unbound := c.eventuallyBinding(t, joinerConsumerPath, group, notServed)
	require.Empty(t, unbound.Status.BoundResources, "nothing is bound from an export that may not serve the identity")
	err := getSheriff(t.Context(), cfg, joinerConsumerPath, group, "any")
	require.Error(t, err)
	require.True(t, apierrors.IsNotFound(err), "the resource does not exist for the consumer of the joiner: %v", err)

	t.Log("The virtual workspace of the joiner serves nothing")
	_, err = virtualWorkspaceSheriffs(t.Context(), cfg, joinerCluster, group, group)
	require.Error(t, err, "an export that may not serve the identity must not read its objects")

	t.Log("The owner serves its consumer through its virtual workspace")
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		names, err := virtualWorkspaceSheriffs(t.Context(), cfg, ownerCluster, group, group)
		if err != nil {
			return false, err.Error()
		}
		return slices.Equal(names, []string{"of-owner"}), "sheriffs seen by the owner: " + joinNames(names)
	}, wait.ForeverTestTimeout, 100*time.Millisecond)

	// F4
	t.Log("The owner names the joiner: both serve one identity")
	c.patchExport(t, ownerPath, group, membersPatch(t, exportReference(logicalcluster.Name(joinerCluster), group)))
	joiner = c.eventuallyExport(t, joinerPath, group, identityValid)
	assert.Equal(t, hash, joiner.Status.IdentityHash)
	require.NotNil(t, joiner.Spec.Identity)
	assert.Nil(t, joiner.Spec.Identity.SecretRef, "a holder that joins by hash has no secret")
	_, err = c.kube.Cluster(joinerPath).CoreV1().Secrets(secretNamespace).Get(t.Context(), group, metav1.GetOptions{})
	assert.True(t, apierrors.IsNotFound(err), "no secret is created for a holder that joins by hash: %v", err)

	owner = c.eventuallyExport(t, ownerPath, group, identityValid)
	require.NotNil(t, owner.Status.Identity.Current, "the owner signed a statement")
	assert.Equal(t, int64(1), owner.Status.Identity.Current.Generation)

	c.eventuallyBinding(t, joinerConsumerPath, group, bound)
	createSheriff(t, cfg, joinerConsumerPath, group, "of-joiner")
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		names, err := virtualWorkspaceSheriffs(t.Context(), cfg, joinerCluster, group, group)
		if err != nil {
			return false, err.Error()
		}
		return containsAll(names, "of-joiner"), "sheriffs seen by the joiner: " + joinNames(names)
	}, wait.ForeverTestTimeout, 100*time.Millisecond, "the named holder serves through its virtual workspace")

	// F5
	t.Log("The owner removes the joiner: it stops serving")
	c.patchExport(t, ownerPath, group, `{"spec":{"identity":{"members":null}}}`)
	c.eventuallyExport(t, joinerPath, group, identityIs(corev1.ConditionFalse, identityv1alpha1.IdentityNotMemberReason))
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		names, err := virtualWorkspaceSheriffs(t.Context(), cfg, joinerCluster, group, group)
		if err == nil {
			return false, "the virtual workspace of the removed holder still serves: " + joinNames(names)
		}
		return true, ""
	}, wait.ForeverTestTimeout, 100*time.Millisecond)
	c.eventuallyBinding(t, joinerConsumerPath, group, notServed)
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		err := getSheriff(t.Context(), cfg, joinerConsumerPath, group, "of-joiner")
		if err == nil {
			return false, "the resource bound from the removed holder is still served"
		}
		// Unavailable, not gone: a 404 would let the garbage collector delete what depends on the objects.
		// The custom resource handler turns every error of the CRD lister but a 404 into a 500.
		return !apierrors.IsNotFound(err) && strings.Contains(err.Error(), "is currently unavailable"), err.Error()
	}, wait.ForeverTestTimeout, 100*time.Millisecond)

	t.Log("The owner keeps serving")
	owner = c.eventuallyExport(t, ownerPath, group, identityValid)
	assert.Equal(t, hash, owner.Status.IdentityHash)
	assert.Equal(t, int64(2), owner.Status.Identity.Current.Generation)
	requireSheriff(t, cfg, ownerConsumerPath, group, "of-owner")
	createSheriff(t, cfg, ownerConsumerPath, group, "of-owner-later")
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		names, err := virtualWorkspaceSheriffs(t.Context(), cfg, ownerCluster, group, group)
		if err != nil {
			return false, err.Error()
		}
		return containsAll(names, "of-owner", "of-owner-later"), "sheriffs seen by the owner: " + joinNames(names)
	}, wait.ForeverTestTimeout, 100*time.Millisecond)
}
