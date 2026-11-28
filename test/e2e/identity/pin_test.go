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
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	kcptesting "github.com/kcp-dev/sdk/testing"
	kcptestinghelpers "github.com/kcp-dev/sdk/testing/helpers"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/identity/holders"
	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// pinnedAt returns a check that the APIBinding is bound and pinned the identity at the generation.
func pinnedAt(generation int64) func(*apisv1alpha2.APIBinding) (bool, string) {
	return func(binding *apisv1alpha2.APIBinding) (bool, string) {
		if ok, reason := bound(binding); !ok {
			return false, reason
		}
		if !conditions.IsTrue(binding, apisv1alpha2.APIExportValid) {
			return false, "the APIExport is not accepted"
		}
		pin := binding.Status.BoundResources[0].IdentityPin
		if pin == nil || pin.Generation != generation {
			return false, "the pin is not at the generation yet"
		}
		return true, ""
	}
}

// pinMismatch is a check that the APIBinding refuses the state of the identity of its APIExport.
func pinMismatch(binding *apisv1alpha2.APIBinding) (bool, string) {
	condition := conditions.Get(binding, apisv1alpha2.APIExportValid)
	if condition == nil || condition.Status != corev1.ConditionFalse || condition.Reason != identityv1alpha1.IdentityPinMismatchReason {
		return false, "the binding does not report a pin mismatch"
	}
	return true, ""
}

// S10, R6: every holder of an identity is gone and one comes back with an older state, as from a backup.
// Nothing remembers the newer state but the binding of a consumer: it refuses the older one.
func TestPinnedBindingRefusesOlderState(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	server := kcptesting.SharedKcpServer(t)
	cfg := server.BaseConfig(t)
	c := newClients(t, cfg)
	group := framework.UniqueGroup(".pin.identity.dev")

	orgPath, _ := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path(), kcptesting.WithType(core.RootCluster.Path(), "organization"))
	providerPath, providerWorkspace := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	consumerPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	provider := holders.APIExportReference(logicalcluster.Name(providerWorkspace.Spec.Cluster), group)
	removed := holders.APIExportReference("some-removed-holder", group)

	outside := newOutsideKey(t)
	exportWith := func(statement identityv1alpha1.Statement) *apisv1alpha2.Identity {
		return &apisv1alpha2.Identity{
			HolderSpec: identityv1alpha1.HolderSpec{
				MasterKey:       identity.PublicKey(outside.key),
				PossessionProof: new(outside.possessionProof(provider)),
				Statement:       &statement,
			},
		}
	}
	// The old statement still names a holder that the newer one removed.
	older := outside.statement(1, removed)
	newer := outside.statement(2)

	t.Log("A consumer binds while the identity is at generation 2")
	c.createSheriffsExport(t, providerPath, group, exportWith(newer))
	c.eventuallyExport(t, providerPath, group, identityValid)
	c.bind(t, providerPath, group, consumerPath)
	c.eventuallyBinding(t, consumerPath, group, pinnedAt(2))
	createSheriff(t, cfg, consumerPath, group, "pinned")

	t.Log("Every holder of the identity is gone: the consumer keeps what it bound")
	require.NoError(t, c.kcp.Cluster(providerPath).ApisV1alpha2().APIExports().Delete(t.Context(), group, metav1.DeleteOptions{}))
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		_, err := c.getExport(t.Context(), providerPath, group)
		return apierrors.IsNotFound(err), "the export still exists"
	}, wait.ForeverTestTimeout, 100*time.Millisecond)
	requireSheriff(t, cfg, consumerPath, group, "pinned")

	t.Log("The holder comes back with the state of generation 1")
	_, err := c.kcp.Cluster(providerPath).ApisV1alpha2().APIExports().Create(t.Context(), &apisv1alpha2.APIExport{
		ObjectMeta: metav1.ObjectMeta{Name: group},
		Spec: apisv1alpha2.APIExportSpec{
			Identity: exportWith(older),
			Resources: []apisv1alpha2.ResourceSchema{{
				Name:   "sheriffs",
				Group:  group,
				Schema: "today.sheriffs." + group,
				Storage: apisv1alpha2.ResourceSchemaStorage{
					CRD: &apisv1alpha2.ResourceSchemaStorageCRD{},
				},
			}},
		},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	restored := c.eventuallyExport(t, providerPath, group, identityValid)
	require.Equal(t, int64(1), restored.Status.Identity.Current.Generation, "nothing but a consumer remembers the newer state")

	t.Log("The pinned binding refuses the older state and its resource is not served")
	refusing := c.eventuallyBinding(t, consumerPath, group, pinMismatch)
	require.NotNil(t, refusing.Status.BoundResources[0].IdentityPin)
	assert.Equal(t, int64(2), refusing.Status.BoundResources[0].IdentityPin.Generation, "the pin does not move back")
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		err := getSheriff(t.Context(), cfg, consumerPath, group, "pinned")
		if err == nil {
			return false, "the resource is still served"
		}
		// Unavailable, not gone: a client must not conclude that the objects were deleted.
		return !apierrors.IsNotFound(err) && strings.Contains(err.Error(), "does not extend the pin"), err.Error()
	}, wait.ForeverTestTimeout, 100*time.Millisecond)

	t.Log("A statement with a higher generation is accepted, the pin moves on")
	c.patchExport(t, providerPath, group, identityPatch(t, map[string]any{
		"statement": replaceStatement(t, outside.statement(3)),
	}))
	c.eventuallyBinding(t, consumerPath, group, pinnedAt(3))
	requireSheriff(t, cfg, consumerPath, group, "pinned")
}
