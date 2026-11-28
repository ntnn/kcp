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
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	"github.com/kcp-dev/sdk/apis/core"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	"github.com/kcp-dev/sdk/identity"
	kcptesting "github.com/kcp-dev/sdk/testing"

	"github.com/kcp-dev/kcp/pkg/identity/holders"
	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// signedBy signs the statement with the key of the signer, whatever identity and master key the statement claims.
// A statement that claims no master key claims the one of the signer.
func signedBy(t *testing.T, statement identity.Statement, signer outsideKey) identityv1alpha1.Statement {
	t.Helper()

	statement.Version = identity.FormatVersion
	statement.Algorithm = identity.Algorithm
	if statement.MasterKey == nil {
		statement.MasterKey = identity.PublicKey(signer.key)
	}
	signed, err := identity.SignStatement(signer.key, statement)
	require.NoError(t, err)
	return identity.StatementToAPI(signed)
}

// S2, S3, S5, S6, S7, S8, S9, S11: what an admin of another workspace can put into an APIExport of their own
// gives them no part in the identity of the victim, with or without keys the victim used before.
// The attacker has the identity hash and everything the victim publishes, as everybody has.
func TestAdversaryInAnotherWorkspace(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	server := kcptesting.SharedKcpServer(t)
	cfg := server.BaseConfig(t)
	c := newClients(t, cfg)

	orgPath, _ := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path(), kcptesting.WithType(core.RootCluster.Path(), "organization"))
	victimPath, victimWorkspace := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	namedPath, namedWorkspace := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	attackerPath, attackerWorkspace := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	consumerPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	attackerConsumerPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath)

	group := framework.UniqueGroup(".victim.identity.dev")
	victim := holders.APIExportReference(logicalcluster.Name(victimWorkspace.Spec.Cluster), group)
	named := holders.APIExportReference(logicalcluster.Name(namedWorkspace.Spec.Cluster), group)

	t.Log("The victim: an identity with a master key outside of kcp, a named second holder and a consumer")
	first := newOutsideKey(t)
	c.createSheriffsExport(t, victimPath, group, &apisv1alpha2.Identity{
		HolderSpec: identityv1alpha1.HolderSpec{
			MasterKey:       identity.PublicKey(first.key),
			PossessionProof: new(first.possessionProof(victim)),
			Statement:       new(first.statement(1, named)),
		},
	})
	c.createSheriffsExport(t, namedPath, group, &apisv1alpha2.Identity{
		HolderSpec: identityv1alpha1.HolderSpec{Hash: first.hash},
	})
	published := c.eventuallyExport(t, victimPath, group, identityValid)
	c.eventuallyExport(t, namedPath, group, identityValid)
	c.bind(t, victimPath, group, consumerPath)
	c.eventuallyBinding(t, consumerPath, group, bound)
	createSheriff(t, cfg, consumerPath, group, "of-the-victim")

	// requireVictim requires that the victim serves and that its identity is at the generation below the master key.
	requireVictim := func(generation int64, masterKey outsideKey) {
		t.Helper()

		export, err := c.getExport(t.Context(), victimPath, group)
		require.NoError(t, err)
		ok, reason := identityValid(export)
		require.True(t, ok, "the victim must go on serving: %s", reason)
		assert.Empty(t, export.Status.Identity.Evidence, "nothing the attacker signed is evidence against the victim")

		state, err := identity.Verify(export.Status.IdentityHash, identity.RecordFromAPI(export.Status.Identity), nil)
		require.NoError(t, err)
		assert.Equal(t, generation, state.Generation)
		assert.Equal(t, identity.PublicKey(masterKey.key), state.MasterKey)
		for _, member := range state.Members {
			assert.NotEqual(t, attackerWorkspace.Spec.Cluster, member.Cluster, "the attacker is not named")
		}
		requireSheriff(t, cfg, consumerPath, group, "of-the-victim")
	}

	// attack creates an APIExport of the attacker that claims the identity of the victim with the given spec.
	// It requires that the export is no member, that a consumer of it is not served
	// and that its virtual workspace gives it nothing. problem is what the export reports about its spec, if anything.
	attack := func(title string, spec identityv1alpha1.HolderSpec, problem string) {
		t.Helper()
		t.Log(title)

		attackGroup := framework.UniqueGroup(".attack.identity.dev")
		spec.Hash = first.hash
		c.createSheriffsExport(t, attackerPath, attackGroup, &apisv1alpha2.Identity{HolderSpec: spec})
		refused := c.eventuallyExport(t, attackerPath, attackGroup, identityIs(corev1.ConditionFalse, identityv1alpha1.IdentityNotMemberReason))
		assert.Equal(t, first.hash, refused.Status.IdentityHash)
		if problem != "" {
			c.eventuallyExport(t, attackerPath, attackGroup, intentRejected(problem))
		}

		c.bind(t, attackerPath, attackGroup, attackerConsumerPath)
		unbound := c.eventuallyBinding(t, attackerConsumerPath, attackGroup, notServed)
		assert.Empty(t, unbound.Status.BoundResources)
		_, err := virtualWorkspaceSheriffs(t.Context(), cfg, attackerWorkspace.Spec.Cluster, attackGroup, attackGroup)
		require.Error(t, err, "the virtual workspace of the attacker must not show the objects of the identity")
	}
	attackerReference := func() identity.HolderReference {
		// The name is chosen by attack; a statement that names another export of the attacker's workspace is as good for the test.
		return holders.APIExportReference(logicalcluster.Name(attackerWorkspace.Spec.Cluster), group)
	}

	// S2
	attack("S2: the attacker copies what the victim publishes into the spec of an own export",
		identityv1alpha1.HolderSpec{
			Statement:       published.Status.Identity.Current,
			PossessionProof: published.Status.Identity.PossessionProof,
		},
		"spec.identity.possessionProof: not a signature of the current master key for this holder")
	requireVictim(1, first)

	// S3
	own := newOutsideKey(t)
	attack("S3: the attacker signs a statement for the hash of the victim with an own key",
		identityv1alpha1.HolderSpec{
			Statement: new(signedBy(t, identity.Statement{
				IdentityHash: first.hash,
				Generation:   50,
				Members:      []identity.HolderReference{attackerReference()},
			}, own)),
			PossessionProof: new(own.possessionProof(attackerReference())),
		},
		"spec.identity.statement: not signed by the current master key")
	requireVictim(1, first)

	// S7
	attack("S7: the attacker presents a statement of an identity of their own for the hash of the victim",
		identityv1alpha1.HolderSpec{
			Statement: new(own.statement(2, attackerReference())),
		},
		"spec.identity.statement")
	requireVictim(1, first)

	// S8
	attack("S8: the attacker names an own key as next master key, without a signature of the current master key",
		identityv1alpha1.HolderSpec{
			Statement: new(func() identityv1alpha1.Statement {
				proof, err := identity.SignNextMaster(own.key, first.hash, 2)
				require.NoError(t, err)
				return signedBy(t, identity.Statement{
					IdentityHash:    first.hash,
					Generation:      2,
					MasterKey:       identity.PublicKey(first.key),
					Members:         []identity.HolderReference{attackerReference()},
					NextMasterKey:   identity.PublicKey(own.key),
					NextMasterProof: proof,
				}, own)
			}()),
		},
		"spec.identity.statement")
	requireVictim(1, first)

	// S9
	t.Log("S9: a transition to a key whose holder did not sign for it is refused, even when the master key signs it")
	c.patchExport(t, victimPath, group, identityPatch(t, map[string]any{
		"statement": replaceStatement(t, signedBy(t, identity.Statement{
			IdentityHash:    first.hash,
			Generation:      2,
			Members:         []identity.HolderReference{named},
			NextMasterKey:   identity.PublicKey(own.key),
			NextMasterProof: []byte("no proof that the holder of the next key agreed to this"),
		}, first)),
	}))
	c.eventuallyExport(t, victimPath, group, intentRejected("spec.identity.statement"))
	requireVictim(1, first)

	// S11
	t.Log("S11: the owner removes the named holder; it replays the statement that named it")
	c.patchExport(t, victimPath, group, identityPatch(t, map[string]any{
		"statement": replaceStatement(t, first.statement(2)),
	}))
	c.eventuallyExport(t, namedPath, group, identityIs(corev1.ConditionFalse, identityv1alpha1.IdentityNotMemberReason))
	c.patchExport(t, namedPath, group, identityPatch(t, map[string]any{
		"statement": replaceStatement(t, first.statement(1, named)),
	}))
	c.patchExport(t, namedPath, group, `{"metadata":{"annotations":{"replayed":"true"}}}`)
	require.Never(t, func() bool {
		export, err := c.getExport(t.Context(), namedPath, group)
		return err == nil && conditions.IsTrue(export, identityv1alpha1.IdentityValid)
	}, 5*time.Second, 200*time.Millisecond, "a removed holder must not come back with an older statement")
	_, err := virtualWorkspaceSheriffs(t.Context(), cfg, namedWorkspace.Spec.Cluster, group, group)
	require.Error(t, err, "the virtual workspace of the removed holder must not show the objects of the identity")
	requireVictim(2, first)

	t.Log("The victim moves its identity to another master key; the attacker gets hold of the superseded one")
	second := newOutsideKey(t)
	c.patchExport(t, victimPath, group, identityPatch(t, map[string]any{
		"statement":       replaceStatement(t, first.transition(3, second.key)),
		"possessionProof": identity.PossessionProofToAPI(mustSignPossession(t, second, first.hash, victim)),
	}))
	c.eventuallyExport(t, victimPath, group, func(export *apisv1alpha2.APIExport) (bool, string) {
		if ok, reason := identityValid(export); !ok {
			return false, reason
		}
		return len(export.Status.Identity.Chain) == 1, "the transition is not stored yet"
	})
	requireVictim(3, second)

	// S5
	attack("S5: the superseded master key signs a statement with a high generation",
		identityv1alpha1.HolderSpec{
			Statement:       new(first.statement(1000, attackerReference())),
			PossessionProof: new(first.possessionProof(attackerReference())),
		},
		"spec.identity.statement: not signed by the current master key")
	requireVictim(3, second)

	// S6
	attack("S6: the superseded master key signs a statement with a generation below the transition",
		identityv1alpha1.HolderSpec{
			Statement: new(first.statement(2, attackerReference())),
		},
		"")
	requireVictim(3, second)

	t.Log("Nothing of all this changes the identity of the victim later on")
	require.Never(t, func() bool {
		export, err := c.getExport(t.Context(), victimPath, group)
		if err != nil {
			return false
		}
		return !conditions.IsTrue(export, identityv1alpha1.IdentityValid) || len(export.Status.Identity.Evidence) > 0 || len(export.Status.Identity.Chain) != 1
	}, 5*time.Second, 200*time.Millisecond)
	requireVictim(3, second)
}

// mustSignPossession signs the proof that the holder has the key, for an identity the key did not start.
func mustSignPossession(t *testing.T, key outsideKey, identityHash string, holder identity.HolderReference) identity.PossessionProof {
	t.Helper()

	proof, err := identity.SignPossession(key.key, identityHash, holder)
	require.NoError(t, err)
	return proof
}
