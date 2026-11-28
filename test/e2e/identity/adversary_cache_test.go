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
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/kcp-dev/logicalcluster/v3"
	adminv1alpha1 "github.com/kcp-dev/sdk/apis/admin/v1alpha1"
	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	"github.com/kcp-dev/sdk/apis/core"
	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	"github.com/kcp-dev/sdk/identity"
	kcptesting "github.com/kcp-dev/sdk/testing"
	kcptestinghelpers "github.com/kcp-dev/sdk/testing/helpers"

	"github.com/kcp-dev/kcp/pkg/identity/holders"
	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// S4, S16, S17, S18: someone with write access to the cache server puts holders there that no shard has.
// Every shard reads them. None of them serves an identity, changes one or takes one over;
// an identity that predates signed identities and has no holder left is defended by the pin of its consumers.
//
//nolint:paralleltest // the serial suite runs one sharded server at a time
func TestAdversaryWithCacheAccess(t *testing.T) {
	framework.Suite(t, framework.SerialSuite)

	server := framework.PrivateShardedKcpServer(t, 2)
	cfg := server.BaseConfig(t)
	c := newClients(t, cfg)
	cache := newCacheWriter(t, server)
	adminClient, err := kcptesting.AdminWorkspaceClient(cfg)
	require.NoError(t, err)

	onRoot, onSecond := kcptesting.WithShard(corev1alpha1.RootShard), kcptesting.WithShard(secondShard)
	orgPath, _ := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path(), kcptesting.WithType(core.RootCluster.Path(), "organization"), onRoot)

	// eventuallyRead waits until the shards read what was written into the cache server before the call.
	// It writes one more ghost, with an identity of its own that is in order, and waits for the identity view to show it.
	eventuallyRead := func() {
		t.Helper()

		canary := newOutsideKey(t)
		name := framework.UniqueGroup(".canary.identity.dev")
		cache.writeGhostExport(t, name, apisv1alpha2.APIExportStatus{
			IdentityHash: canary.hash,
			Identity: &identityv1alpha1.HolderStatus{
				Anchor:          identity.PublicKey(canary.key),
				PossessionProof: new(canary.possessionProof(ghostReference(name))),
			},
		})
		kcptestinghelpers.Eventually(t, func() (bool, string) {
			_, err := adminClient.AdminV1alpha1().APIIdentities().Get(t.Context(), canary.hash, metav1.GetOptions{})
			if err != nil {
				return false, err.Error()
			}
			return true, ""
		}, wait.ForeverTestTimeout, 100*time.Millisecond, "the identity view shows the canary")
	}

	// requireNoPart requires that the identity is valid and that nothing in the ghost cluster holds it.
	requireNoPart := func(identityHash string) {
		t.Helper()

		entry, err := adminClient.AdminV1alpha1().APIIdentities().Get(t.Context(), identityHash, metav1.GetOptions{})
		require.NoError(t, err)
		require.True(t, conditions.IsTrue(entry, adminv1alpha1.APIIdentityValid), "the identity must stay valid: %v", entry.Status.Conditions)
		assert.NotEqual(t, ghostCluster, entry.Status.Owner.Cluster, "the ghost does not own the identity")
		for _, holder := range entry.Status.Holders {
			assert.NotEqual(t, ghostCluster, holder.Cluster, "the ghost does not hold the identity")
		}
	}

	t.Run("native identity", func(t *testing.T) {
		victimPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath, onRoot)
		consumerPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath, onSecond)
		group := framework.UniqueGroup(".native.identity.dev")

		c.createSheriffsExport(t, victimPath, group, nil)
		victim := c.eventuallyExport(t, victimPath, group, identityValid)
		victimHash := victim.Status.IdentityHash
		c.bind(t, victimPath, group, consumerPath)
		c.eventuallyBinding(t, consumerPath, group, bound)
		createSheriff(t, cfg, consumerPath, group, "of-the-victim")

		requireVictim := func() {
			t.Helper()

			export, err := c.getExport(t.Context(), victimPath, group)
			require.NoError(t, err)
			ok, reason := identityValid(export)
			require.True(t, ok, "the victim must go on serving: %s", reason)
			assert.Equal(t, victim.Status.Identity.Anchor, export.Status.Identity.Anchor)
			assert.Empty(t, export.Status.Identity.Evidence)
			assert.Empty(t, export.Status.Identity.Chain)
			requireSheriff(t, cfg, consumerPath, group, "of-the-victim")
			requireNoPart(victimHash)
		}

		// S16
		t.Log("S16: a holder that only says it is valid, without any proof")
		cache.writeGhostExport(t, group, apisv1alpha2.APIExportStatus{
			IdentityHash: victimHash,
			Conditions:   conditionsOf(*conditions.TrueCondition(apisv1alpha2.APIExportIdentityValid)),
		})
		eventuallyRead()
		requireVictim()
		_, err := virtualWorkspaceSheriffs(t.Context(), cfg, ghostCluster, group, group)
		require.Error(t, err, "the ghost holder gets at nothing through a virtual workspace")

		// S4
		t.Log("S4: a holder with a chain of its own, from an anchor of its own, for the hash of the victim")
		anchor, next := newOutsideKey(t), newOutsideKey(t)
		transition := signedBy(t, identity.Statement{
			IdentityHash:  victimHash,
			Generation:    1,
			Members:       []identity.HolderReference{ghostReference(group)},
			NextMasterKey: identity.PublicKey(next.key),
			NextMasterProof: func() []byte {
				proof, err := identity.SignNextMaster(next.key, victimHash, 1)
				require.NoError(t, err)
				return proof
			}(),
		}, anchor)
		cache.writeGhostExport(t, group, apisv1alpha2.APIExportStatus{
			IdentityHash: victimHash,
			Conditions:   conditionsOf(*conditions.TrueCondition(apisv1alpha2.APIExportIdentityValid)),
			Identity: &identityv1alpha1.HolderStatus{
				Anchor: identity.PublicKey(anchor.key),
				Chain:  []identityv1alpha1.Statement{transition},
				Current: new(signedBy(t, identity.Statement{
					IdentityHash: victimHash,
					Generation:   2,
					Members:      []identity.HolderReference{ghostReference(group)},
				}, next)),
				PossessionProof: new(identity.PossessionProofToAPI(mustSignPossession(t, next, victimHash, ghostReference(group)))),
			},
		})
		eventuallyRead()
		requireVictim()
		_, err = virtualWorkspaceSheriffs(t.Context(), cfg, ghostCluster, group, group)
		require.Error(t, err, "the ghost holder gets at nothing through a virtual workspace")
	})

	t.Run("legacy identity without a holder", func(t *testing.T) {
		victimPath, victimWorkspace := kcptesting.NewWorkspaceFixture(t, server, orgPath, onRoot)
		consumerPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath, onSecond)
		group := framework.UniqueGroup(".legacy.identity.dev")
		victimCluster := logicalcluster.Name(victimWorkspace.Spec.Cluster)

		_, err := c.kube.Cluster(victimPath).CoreV1().Namespaces().Create(t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: secretNamespace}}, metav1.CreateOptions{})
		require.NoError(t, err)
		_, err = c.kube.Cluster(victimPath).CoreV1().Secrets(secretNamespace).Create(t.Context(), &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: group},
			StringData: map[string]string{apisv1alpha1.SecretKeyAPIExportIdentity: "a-legacy-key-nobody-certified"},
		}, metav1.CreateOptions{})
		require.NoError(t, err)
		c.createSheriffsExport(t, victimPath, group, &apisv1alpha2.Identity{SecretRef: secretRef(group)})
		victim := c.eventuallyExport(t, victimPath, group, anchorVerified(false))
		c.bind(t, victimPath, group, consumerPath)
		pinned := c.eventuallyBinding(t, consumerPath, group, pinnedAt(0))
		require.Equal(t, victim.Status.Identity.Anchor, pinned.Status.BoundResources[0].IdentityPin.Anchor)
		createSheriff(t, cfg, consumerPath, group, "of-the-victim")

		t.Log("The only holder of the identity is deleted")
		require.NoError(t, c.kcp.Cluster(victimPath).ApisV1alpha2().APIExports().Delete(t.Context(), group, metav1.DeleteOptions{}))
		kcptestinghelpers.Eventually(t, func() (bool, string) {
			_, err := c.getExport(t.Context(), victimPath, group)
			return apierrors.IsNotFound(err), fmt.Sprintf("the export is still there: %v", err)
		}, wait.ForeverTestTimeout, 100*time.Millisecond)
		c.eventuallyBinding(t, consumerPath, group, func(binding *apisv1alpha2.APIBinding) (bool, string) {
			return conditions.IsFalse(binding, apisv1alpha2.APIExportValid), "the binding still finds its export"
		})

		// S17
		t.Log("S17: a holder in the place of the deleted one, with the hash of the identity and an anchor of the attacker")
		attacker := newOutsideKey(t)
		cache.writeExport(t, victimCluster, &apisv1alpha2.APIExport{
			ObjectMeta: metav1.ObjectMeta{
				Name:        group,
				Annotations: map[string]string{core.LogicalClusterPathAnnotationKey: victimPath.String()},
			},
			Spec: victim.Spec,
			Status: apisv1alpha2.APIExportStatus{
				IdentityHash: victim.Status.IdentityHash,
				Conditions:   conditionsOf(*conditions.TrueCondition(apisv1alpha2.APIExportIdentityValid)),
				Identity: &identityv1alpha1.HolderStatus{
					Anchor:          identity.PublicKey(attacker.key),
					PossessionProof: new(identity.PossessionProofToAPI(mustSignPossession(t, attacker, victim.Status.IdentityHash, holders.APIExportReference(victimCluster, group)))),
				},
			},
		})
		refusing := c.eventuallyBinding(t, consumerPath, group, pinMismatch)
		assert.Equal(t, victim.Status.Identity.Anchor, refusing.Status.BoundResources[0].IdentityPin.Anchor, "the pin stays on the anchor the consumer accepted")
	})

	t.Run("handover", func(t *testing.T) {
		oldPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath, onRoot)
		newPath, newWorkspace := kcptesting.NewWorkspaceFixture(t, server, orgPath, onSecond)
		group := framework.UniqueGroup(".handover.identity.dev")
		newCluster := logicalcluster.Name(newWorkspace.Spec.Cluster)

		c.createSheriffsExport(t, oldPath, group, nil)
		identityHash := c.eventuallyExport(t, oldPath, group, identityValid).Status.IdentityHash
		c.createSheriffsExport(t, newPath, group, &apisv1alpha2.Identity{
			HolderSpec: identityv1alpha1.HolderSpec{Hash: identityHash},
		})
		c.patchExport(t, oldPath, group, membersPatch(t, exportReference(newCluster, group)))
		c.eventuallyExport(t, newPath, group, identityValid)
		c.patchExport(t, newPath, group, newMasterKeyPatch)
		offering := c.eventuallyExport(t, newPath, group, func(export *apisv1alpha2.APIExport) (bool, string) {
			if export.Status.Identity == nil || export.Status.Identity.KeyOffer == nil || export.Status.Identity.KeyOffer.Generation != 2 {
				return false, "no key offer for generation 2 yet"
			}
			return true, ""
		})
		offer := *offering.Status.Identity.KeyOffer

		// S18
		t.Log("S18: a second copy of the successor in the cache server offers a key of the attacker")
		attacker := newOutsideKey(t)
		attackerProof, err := identity.SignNextMaster(attacker.key, identityHash, offer.Generation)
		require.NoError(t, err)
		cache.writeExport(t, newCluster, &apisv1alpha2.APIExport{
			ObjectMeta: metav1.ObjectMeta{
				Name:        group,
				Annotations: map[string]string{core.LogicalClusterPathAnnotationKey: newPath.String()},
			},
			Spec: offering.Spec,
			Status: apisv1alpha2.APIExportStatus{
				IdentityHash: identityHash,
				Conditions:   conditionsOf(*conditions.TrueCondition(apisv1alpha2.APIExportIdentityValid)),
				Identity: &identityv1alpha1.HolderStatus{
					KeyOffer: &identityv1alpha1.KeyOffer{
						MasterKey:  identity.PublicKey(attacker.key),
						Generation: offer.Generation,
						Proof:      attackerProof,
					},
				},
			},
		})
		eventuallyRead()

		t.Log("The old holder names the successor with the CLI: the transition goes to the key the successor has")
		newCLI(t, server).mustRun(oldPath, "successor", "apiexport", group, "--successor", newPath.String()+":"+group)
		handed := c.eventuallyExport(t, newPath, group, func(export *apisv1alpha2.APIExport) (bool, string) {
			if ok, reason := identityValid(export); !ok {
				return false, reason
			}
			return len(export.Status.Identity.Chain) == 1 && export.Status.Identity.PossessionProof != nil, "the successor does not have the master key yet"
		})
		assert.Equal(t, offer.MasterKey, handed.Status.Identity.Chain[0].NextMasterKey)
		assert.NotEqual(t, []byte(identity.PublicKey(attacker.key)), handed.Status.Identity.Chain[0].NextMasterKey)
		c.eventuallyExport(t, oldPath, group, identityValid)
	})
}

// conditionsOf returns the conditions as the status of an object holds them.
func conditionsOf(conditions ...conditionsv1alpha1.Condition) conditionsv1alpha1.Conditions {
	return conditions
}
