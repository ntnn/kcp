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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	"github.com/kcp-dev/sdk/apis/core"
	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	"github.com/kcp-dev/sdk/identity"
	kcptesting "github.com/kcp-dev/sdk/testing"

	"github.com/kcp-dev/kcp/pkg/identity/holders"
	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// leakedKey is the master key an attacker read from the identity secret of the victim.
func (c clients) leakedKey(t *testing.T, path logicalcluster.Path, name string) outsideKey {
	t.Helper()

	secret, err := c.kube.Cluster(path).CoreV1().Secrets(secretNamespace).Get(t.Context(), name, metav1.GetOptions{})
	require.NoError(t, err)
	key, err := identity.ReadKey(secret, identity.SecretKeyMaster)
	require.NoError(t, err)
	export, err := c.getExport(t.Context(), path, name)
	require.NoError(t, err)
	return outsideKey{t: t, key: key, hash: export.Status.IdentityHash}
}

// R1, R7: whoever has the current master key of an identity has the identity.
// Nothing in kcp tells the owner from the thief; the instance admin gives it back with a recovery.
//
//nolint:paralleltest // the serial suite runs one server at a time
func TestAdversaryWithMasterKey(t *testing.T) {
	framework.Suite(t, framework.SerialSuite)

	platform := newPlatformKey(t)
	server := newGatedServer(t)
	c := server.start(true, platformKeysFlag+writePlatformKeys(t, platform))
	cfg := server.config()
	plugin := newCLI(t, server.running)
	platformKeyFile := writePrivateKey(t, platform.key)

	orgPath := server.workspace(c, core.RootCluster.Path(), kcptesting.WithType(core.RootCluster.Path(), "organization"))
	clusterOf := func(path logicalcluster.Path) logicalcluster.Name {
		t.Helper()
		logicalCluster, err := c.kcp.Cluster(path).CoreV1alpha1().LogicalClusters().Get(t.Context(), corev1alpha1.LogicalClusterName, metav1.GetOptions{})
		require.NoError(t, err)
		return logicalcluster.From(logicalCluster)
	}

	// recoverVictim asks the victim for a key of its own and lets the instance admin recover the identity to it.
	recoverVictim := func(victimPath logicalcluster.Path, group string) {
		t.Helper()

		c.patchExport(t, victimPath, group, newMasterKeyPatch)
		c.eventuallyExport(t, victimPath, group, func(export *apisv1alpha2.APIExport) (bool, string) {
			return export.Status.Identity != nil && export.Status.Identity.KeyOffer != nil, "the victim offers no key yet"
		})
		plugin.mustRun(victimPath, "recover", "apiexport", group, "--platform-key", platformKeyFile, "--offered-key")
		recovered := c.eventuallyExport(t, victimPath, group, recoveredAt(1))
		require.NotNil(t, recovered.Status.Identity.PossessionProof, "the victim has the master key of the recovered identity")
	}

	t.Run("R1: takeover by a transition", func(t *testing.T) {
		victimPath := server.workspace(c, orgPath)
		attackerPath := server.workspace(c, orgPath)
		consumerPath := server.workspace(c, orgPath)
		group := framework.UniqueGroup(".takeover.identity.dev")
		attacker := holders.APIExportReference(clusterOf(attackerPath), group)

		c.createSheriffsExport(t, victimPath, group, nil)
		c.eventuallyExport(t, victimPath, group, identityValid)
		c.bind(t, victimPath, group, consumerPath)
		c.eventuallyBinding(t, consumerPath, group, bound)
		createSheriff(t, cfg, consumerPath, group, "of-the-victim")

		t.Log("The attacker reads the master key of the victim and moves the identity to a key of their own")
		leaked := c.leakedKey(t, victimPath, group)
		own := newOutsideKey(t)
		c.createSheriffsExport(t, attackerPath, group, &apisv1alpha2.Identity{
			HolderSpec: identityv1alpha1.HolderSpec{
				Hash:            leaked.hash,
				Statement:       new(leaked.transition(1, own.key, attacker)),
				PossessionProof: new(identity.PossessionProofToAPI(mustSignPossession(t, own, leaked.hash, attacker))),
			},
		})

		t.Log("The attacker has the identity: its export serves, the one of the victim does not")
		c.eventuallyExport(t, attackerPath, group, identityValid)
		c.eventuallyExport(t, victimPath, group, identityIs(corev1.ConditionFalse, identityv1alpha1.IdentityNotMemberReason))
		c.eventuallyBinding(t, consumerPath, group, notServed)

		t.Log("The instance admin recovers the identity to a key of the victim")
		recoverVictim(victimPath, group)
		c.eventuallyExport(t, attackerPath, group, identityIs(corev1.ConditionFalse, identityv1alpha1.IdentityNotMemberReason))
		c.eventuallyBinding(t, consumerPath, group, pinnedAtRecovery(1))
		requireSheriff(t, cfg, consumerPath, group, "of-the-victim")

		t.Log("The key the attacker moved the identity to signs nothing below the recovery")
		c.patchExport(t, attackerPath, group, identityPatch(t, map[string]any{
			"statement": replaceStatement(t, signedBy(t, identity.Statement{
				IdentityHash: leaked.hash,
				Generation:   5,
				Members:      []identity.HolderReference{attacker},
			}, own)),
		}))
		c.eventuallyExport(t, attackerPath, group, intentRejected("spec.identity.statement: not signed by the current master key"))
		c.eventuallyExport(t, victimPath, group, recoveredAt(1))
	})

	t.Run("R7: the highest generation", func(t *testing.T) {
		victimPath := server.workspace(c, orgPath)
		attackerPath := server.workspace(c, orgPath)
		group := framework.UniqueGroup(".exhausted.identity.dev")
		attacker := holders.APIExportReference(clusterOf(attackerPath), group)

		c.createSheriffsExport(t, victimPath, group, nil)
		c.eventuallyExport(t, victimPath, group, identityValid)

		t.Log("The attacker reads the master key of the victim and names itself with the highest generation there is")
		leaked := c.leakedKey(t, victimPath, group)
		c.createSheriffsExport(t, attackerPath, group, &apisv1alpha2.Identity{
			HolderSpec: identityv1alpha1.HolderSpec{
				Hash:      leaked.hash,
				Statement: new(leaked.statement(identity.MaxGeneration, attacker)),
			},
		})
		c.eventuallyExport(t, attackerPath, group, identityValid)

		t.Log("The victim cannot sign the attacker out: no generation is higher")
		c.patchExport(t, victimPath, group, membersPatch(t, exportReference(clusterOf(victimPath), group)))
		stuck := c.eventuallyExport(t, victimPath, group, intentRejected("the generation of the identity cannot rise any more"))
		assert.Equal(t, identity.MaxGeneration, stuck.Status.Identity.Current.Generation)
		c.eventuallyExport(t, attackerPath, group, identityValid)

		t.Log("The instance admin recovers the identity to a key of the victim: generations start again")
		recoverVictim(victimPath, group)
		c.eventuallyExport(t, attackerPath, group, identityIs(corev1.ConditionFalse, identityv1alpha1.IdentityNotMemberReason))
		t.Log("The member list the victim could not sign before is signed below the recovery")
		c.eventuallyExport(t, victimPath, group, func(export *apisv1alpha2.APIExport) (bool, string) {
			if ok, reason := recoveredAt(1)(export); !ok {
				return false, reason
			}
			current := export.Status.Identity.Current
			if current == nil || len(current.Members) != 1 {
				return false, "the victim signed no statement below the recovery yet"
			}
			return current.Generation == 1 && conditions.Get(export, identityv1alpha1.IdentityIntentApplied) == nil, "spec.identity of the victim is not in force yet"
		})
	})
}
