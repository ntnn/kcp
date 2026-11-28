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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	"github.com/kcp-dev/sdk/apis/core"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	kcptesting "github.com/kcp-dev/sdk/testing"
	kcptestinghelpers "github.com/kcp-dev/sdk/testing/helpers"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// successorPatch returns a merge patch that names a successor on an APIExport.
func successorPatch(t *testing.T, successor identityv1alpha1.Successor) string {
	t.Helper()

	patch, err := json.Marshal(map[string]any{
		"spec": map[string]any{
			"identity": map[string]any{
				"successor": successor,
			},
		},
	})
	require.NoError(t, err)
	return string(patch)
}

// F6, F7: an identity is handed from one APIExport to another on another shard.
// The hash stays the same, the old export can be deleted and the new one keeps serving.
func TestHandover(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	server := kcptesting.SharedKcpServer(t)
	cfg := server.BaseConfig(t)
	c := newClients(t, cfg)
	group := framework.UniqueGroup(".handover.identity.dev")

	orgPath, _ := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path(), kcptesting.WithType(core.RootCluster.Path(), "organization"))
	// The fixture spreads the workspaces of a test over the shards: old and new holder are on different ones.
	oldPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	newPath, newWorkspace := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	oldConsumerPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	newConsumerPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	newCluster := newWorkspace.Spec.Cluster

	t.Log("The old holder creates the identity and serves a consumer")
	c.createSheriffsExport(t, oldPath, group, nil)
	hash := c.eventuallyExport(t, oldPath, group, identityValid).Status.IdentityHash
	c.bind(t, oldPath, group, oldConsumerPath)
	c.eventuallyBinding(t, oldConsumerPath, group, bound)
	createSheriff(t, cfg, oldConsumerPath, group, "before-handover")

	t.Log("The new holder joins, is named and asks for a master key of its own")
	c.createSheriffsExport(t, newPath, group, &apisv1alpha2.Identity{
		HolderSpec: identityv1alpha1.HolderSpec{Hash: hash},
	})
	c.patchExport(t, oldPath, group, membersPatch(t, exportReference(logicalcluster.Name(newCluster), group)))
	c.eventuallyExport(t, newPath, group, identityValid)
	c.patchExport(t, newPath, group, newMasterKeyPatch)
	offering := c.eventuallyExport(t, newPath, group, func(export *apisv1alpha2.APIExport) (bool, string) {
		// The offer is renewed when the generation moves: wait for the one after the member change.
		if export.Status.Identity == nil || export.Status.Identity.KeyOffer == nil || export.Status.Identity.KeyOffer.Generation != 2 {
			return false, "no key offer for generation 2 yet"
		}
		return true, ""
	})
	offer := *offering.Status.Identity.KeyOffer
	require.NotNil(t, offering.Spec.Identity.SecretRef, "the new holder got a secret for its key")
	secret, err := c.kube.Cluster(newPath).CoreV1().Secrets(secretNamespace).Get(t.Context(), group, metav1.GetOptions{})
	require.NoError(t, err)
	require.Contains(t, secret.Data, identity.SecretKeyNextMaster)
	require.NotContains(t, secret.Data, identity.SecretKeyMaster, "the key of the new holder is no master key before the transition")

	t.Log("The old holder names the new one as successor, with the offer read in the workspace of the new holder")
	c.patchExport(t, oldPath, group, successorPatch(t, identityv1alpha1.Successor{
		Reference: exportReference(logicalcluster.Name(newCluster), group),
		KeyOffer:  offer,
	}))

	t.Log("The new holder has the master key")
	taken := c.eventuallyExport(t, newPath, group, func(export *apisv1alpha2.APIExport) (bool, string) {
		if _, requested := export.Annotations[identityv1alpha1.NewMasterKeyAnnotation]; requested {
			return false, "the request is still pending"
		}
		if export.Status.Identity.PossessionProof == nil || export.Status.Identity.KeyOffer != nil {
			return false, "the new holder has not taken the master key yet"
		}
		return identityValid(export)
	})
	assert.Equal(t, hash, taken.Status.IdentityHash, "the hash stays the same through the handover")
	require.Len(t, taken.Status.Identity.Chain, 1)
	assert.Equal(t, offer.MasterKey, taken.Status.Identity.Chain[0].NextMasterKey)
	secret, err = c.kube.Cluster(newPath).CoreV1().Secrets(secretNamespace).Get(t.Context(), group, metav1.GetOptions{})
	require.NoError(t, err)
	master, err := identity.ReadKey(secret, identity.SecretKeyMaster)
	require.NoError(t, err)
	assert.Equal(t, offer.MasterKey, []byte(identity.PublicKey(master)))

	t.Log("The old holder serves on because it is named, and its superseded key is deleted")
	old := c.eventuallyExport(t, oldPath, group, func(export *apisv1alpha2.APIExport) (bool, string) {
		if slices.Contains(export.Finalizers, identityv1alpha1.HandoverFinalizer) {
			return false, "the handover finalizer is still set"
		}
		if export.Status.Identity.PossessionProof != nil {
			return false, "the old holder still publishes a possession proof"
		}
		return identityValid(export)
	})
	assert.Equal(t, hash, old.Status.IdentityHash)
	assert.Equal(t, taken.Status.Identity.Chain, old.Status.Identity.Chain)
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		secret, err := c.kube.Cluster(oldPath).CoreV1().Secrets(secretNamespace).Get(t.Context(), group, metav1.GetOptions{})
		if err != nil {
			return false, err.Error()
		}
		_, kept := secret.Data[identity.SecretKeyMaster]
		return !kept, "the superseded master key is still in the secret"
	}, wait.ForeverTestTimeout, 100*time.Millisecond)

	// F7
	t.Log("The old holder is deleted: the new holder has the transition")
	require.NoError(t, c.kcp.Cluster(oldPath).ApisV1alpha2().APIExports().Delete(t.Context(), group, metav1.DeleteOptions{}))
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		_, err := c.getExport(t.Context(), oldPath, group)
		if apierrors.IsNotFound(err) {
			return true, ""
		}
		return false, "the old holder still exists"
	}, wait.ForeverTestTimeout, 100*time.Millisecond)

	// F6
	survivor := c.eventuallyExport(t, newPath, group, identityValid)
	assert.Equal(t, hash, survivor.Status.IdentityHash)
	assert.Len(t, survivor.Status.Identity.Chain, 1, "the chain is kept by the new holder")

	t.Log("The new holder serves a new consumer, the consumer of the old holder keeps its objects")
	c.bind(t, newPath, group, newConsumerPath)
	c.eventuallyBinding(t, newConsumerPath, group, bound)
	createSheriff(t, cfg, newConsumerPath, group, "after-handover")
	requireSheriff(t, cfg, oldConsumerPath, group, "before-handover")
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		names, err := virtualWorkspaceSheriffs(t.Context(), cfg, newCluster, group, group)
		if err != nil {
			return false, err.Error()
		}
		return containsAll(names, "after-handover"), "sheriffs seen by the new holder: " + joinNames(names)
	}, wait.ForeverTestTimeout, 100*time.Millisecond)
}
