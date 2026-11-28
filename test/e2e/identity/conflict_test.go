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
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/kcp-dev/logicalcluster/v3"
	adminv1alpha1 "github.com/kcp-dev/sdk/apis/admin/v1alpha1"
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

// outsideKey is a master key that is kept by the test, outside of kcp,
// and signs for the identity of one APIExport.
type outsideKey struct {
	t *testing.T

	key  ed25519.PrivateKey
	hash string
}

func newOutsideKey(t *testing.T) outsideKey {
	t.Helper()

	key, err := identity.GenerateMasterKey()
	require.NoError(t, err)
	return outsideKey{
		t:    t,
		key:  key,
		hash: identity.NativeHash(identity.PublicKey(key)),
	}
}

// statement signs a statement of the key that names the APIExports at the references.
func (outside outsideKey) statement(generation int64, members ...identity.HolderReference) identityv1alpha1.Statement {
	outside.t.Helper()

	statement, err := identity.SignStatement(outside.key, identity.Statement{
		Version:      identity.FormatVersion,
		Algorithm:    identity.Algorithm,
		IdentityHash: outside.hash,
		Generation:   generation,
		MasterKey:    identity.PublicKey(outside.key),
		Members:      members,
	})
	require.NoError(outside.t, err)
	return identity.StatementToAPI(statement)
}

// possessionProof signs the proof that the APIExport at the reference has the key.
func (outside outsideKey) possessionProof(holder identity.HolderReference) identityv1alpha1.PossessionProof {
	outside.t.Helper()

	proof, err := identity.SignPossession(outside.key, outside.hash, holder)
	require.NoError(outside.t, err)
	return identity.PossessionProofToAPI(proof)
}

// replaceStatement returns the statement in a form that replaces the one an APIExport has in a merge patch.
// A merge patch keeps every field it does not mention: without the explicit nulls
// the members of the old statement would stay and the signature of the new one would not verify.
func replaceStatement(t *testing.T, statement identityv1alpha1.Statement) map[string]any {
	t.Helper()

	encoded, err := json.Marshal(statement)
	require.NoError(t, err)
	fields := map[string]any{}
	require.NoError(t, json.Unmarshal(encoded, &fields))
	for _, optional := range []string{"members", "nextMasterKey", "nextMasterProof"} {
		if _, set := fields[optional]; !set {
			fields[optional] = nil
		}
	}
	return fields
}

// identityPatch returns a merge patch that sets fields of spec.identity of an APIExport.
func identityPatch(t *testing.T, fields map[string]any) string {
	t.Helper()

	patch, err := json.Marshal(map[string]any{
		"spec": map[string]any{
			"identity": fields,
		},
	})
	require.NoError(t, err)
	return string(patch)
}

// F8: two statements of the master key with one generation invalidate the identity for every holder, on both shards.
// A statement with a higher generation restores it.
func TestStatementConflict(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	server := kcptesting.SharedKcpServer(t)
	cfg := server.BaseConfig(t)
	c := newClients(t, cfg)
	adminClient, err := kcptesting.AdminWorkspaceClient(cfg)
	require.NoError(t, err)
	group := framework.UniqueGroup(".conflict.identity.dev")

	orgPath, _ := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path(), kcptesting.WithType(core.RootCluster.Path(), "organization"))
	// The fixture spreads the workspaces of a test over the shards: the two holders are on different ones.
	ownerPath, ownerWorkspace := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	namedPath, namedWorkspace := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	owner := holders.APIExportReference(logicalcluster.Name(ownerWorkspace.Spec.Cluster), group)
	named := holders.APIExportReference(logicalcluster.Name(namedWorkspace.Spec.Cluster), group)

	outside := newOutsideKey(t)

	t.Log("An identity whose master key is outside of kcp, with one holder that has a proof and one that is named")
	c.createSheriffsExport(t, ownerPath, group, &apisv1alpha2.Identity{
		HolderSpec: identityv1alpha1.HolderSpec{
			MasterKey:       identity.PublicKey(outside.key),
			PossessionProof: new(outside.possessionProof(owner)),
			Statement:       new(outside.statement(1, named)),
		},
	})
	c.createSheriffsExport(t, namedPath, group, &apisv1alpha2.Identity{
		HolderSpec: identityv1alpha1.HolderSpec{Hash: outside.hash},
	})
	c.eventuallyExport(t, ownerPath, group, identityValid)
	c.eventuallyExport(t, namedPath, group, identityValid)

	eventuallyEntry := func(check func(*adminv1alpha1.APIIdentity) (bool, string)) {
		t.Helper()
		kcptestinghelpers.Eventually(t, func() (bool, string) {
			entry, err := adminClient.AdminV1alpha1().APIIdentities().Get(t.Context(), outside.hash, metav1.GetOptions{})
			if err != nil {
				return false, err.Error()
			}
			return check(entry)
		}, wait.ForeverTestTimeout, 100*time.Millisecond, "APIIdentity %s", outside.hash)
	}
	eventuallyEntry(func(entry *adminv1alpha1.APIIdentity) (bool, string) {
		if !conditions.IsTrue(entry, adminv1alpha1.APIIdentityValid) || len(entry.Status.Holders) != 1 {
			return false, "the identity view does not show a valid identity with one holder yet"
		}
		return entry.Status.Owner.Cluster == owner.Cluster, "the owner is " + entry.Status.Owner.Cluster
	})

	t.Log("The master key signs a second statement with the same generation: the identity is invalid for every holder")
	c.patchExport(t, namedPath, group, identityPatch(t, map[string]any{
		"statement": replaceStatement(t, outside.statement(1, named, owner)),
	}))
	for _, path := range []logicalcluster.Path{ownerPath, namedPath} {
		conflicted := c.eventuallyExport(t, path, group, identityIs(corev1.ConditionFalse, identityv1alpha1.IdentityStatementConflictReason))
		assert.Len(t, conflicted.Status.Identity.Evidence, 2, "both statements are kept as evidence")
		assert.Nil(t, conflicted.Status.Identity.Current)
	}
	eventuallyEntry(func(entry *adminv1alpha1.APIIdentity) (bool, string) {
		condition := conditions.Get(entry, adminv1alpha1.APIIdentityValid)
		if condition == nil || condition.Status != corev1.ConditionFalse || condition.Reason != string(identity.ReasonStatementConflict) {
			return false, "the identity view does not show the conflict yet"
		}
		return len(entry.Status.Holders) == 0, "the identity view still lists holders"
	})

	eventuallyMetric(t, server, "kcp_identity_invalid_holders", map[string]string{
		"resource": "apiexports",
		"reason":   identityv1alpha1.IdentityStatementConflictReason,
	}, 2)

	t.Log("A statement with a higher generation restores the identity")
	c.patchExport(t, ownerPath, group, identityPatch(t, map[string]any{
		"statement": replaceStatement(t, outside.statement(2, named)),
	}))
	for _, path := range []logicalcluster.Path{ownerPath, namedPath} {
		restored := c.eventuallyExport(t, path, group, identityValid)
		assert.Empty(t, restored.Status.Identity.Evidence)
		require.NotNil(t, restored.Status.Identity.Current)
		assert.Equal(t, int64(2), restored.Status.Identity.Current.Generation)
	}
	eventuallyEntry(func(entry *adminv1alpha1.APIIdentity) (bool, string) {
		return conditions.IsTrue(entry, adminv1alpha1.APIIdentityValid) && len(entry.Status.Holders) == 1, "the identity view does not show the restored identity yet"
	})

	t.Log("Each of the two holders stored the first and the repairing statement")
	eventuallyMetric(t, server, "kcp_identity_statements_stored_total", map[string]string{"identity_hash": outside.hash}, 4)
}
