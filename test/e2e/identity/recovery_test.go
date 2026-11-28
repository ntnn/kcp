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
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	"github.com/kcp-dev/sdk/identity"
	kcptesting "github.com/kcp-dev/sdk/testing"
	kcptestinghelpers "github.com/kcp-dev/sdk/testing/helpers"

	"github.com/kcp-dev/kcp/pkg/identity/holders"
	"github.com/kcp-dev/kcp/test/e2e/framework"
)

const (
	// platformKeysFlag is the flag a server gets its platform keys with.
	platformKeysFlag = "--identity-platform-keys-file="

	// secondShard is the name sharded-test-server gives the shard after the root shard.
	secondShard = gateOffShard
)

// platformKey is a key of the instance admin that certifies and recovers identities.
type platformKey struct {
	t   *testing.T
	key ed25519.PrivateKey
}

func newPlatformKey(t *testing.T) platformKey {
	t.Helper()

	key, err := identity.GenerateMasterKey()
	require.NoError(t, err)
	return platformKey{t: t, key: key}
}

// recovery signs a recovery of the identity to the master key.
func (platform platformKey) recovery(identityHash string, counter int64, masterKey ed25519.PublicKey, members ...identity.HolderReference) identityv1alpha1.Recovery {
	platform.t.Helper()

	recovery, err := identity.SignRecovery(platform.key, identityHash, counter, masterKey, members)
	require.NoError(platform.t, err)
	return identity.RecoveryToAPI(recovery)
}

// writePlatformKeys writes the public keys to a new platform key file and returns its path.
func writePlatformKeys(t *testing.T, keys ...platformKey) string {
	t.Helper()

	var data []byte
	for _, platform := range keys {
		encoded, err := identity.EncodePublicKeyPEM(identity.PublicKey(platform.key))
		require.NoError(t, err)
		data = append(data, encoded...)
	}
	path := filepath.Join(t.TempDir(), "platform-keys.pem")
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

// transition signs the statement with which the outside key hands the identity to the next key.
func (outside outsideKey) transition(generation int64, next ed25519.PrivateKey, members ...identity.HolderReference) identityv1alpha1.Statement {
	outside.t.Helper()

	proof, err := identity.SignNextMaster(next, outside.hash, generation)
	require.NoError(outside.t, err)
	statement, err := identity.SignStatement(outside.key, identity.Statement{
		Version:         identity.FormatVersion,
		Algorithm:       identity.Algorithm,
		IdentityHash:    outside.hash,
		Generation:      generation,
		MasterKey:       identity.PublicKey(outside.key),
		Members:         members,
		NextMasterKey:   identity.PublicKey(next),
		NextMasterProof: proof,
	})
	require.NoError(outside.t, err)
	return identity.StatementToAPI(statement)
}

// intentRejected returns a check that the APIExport reports a part of spec.identity that did not take effect.
func intentRejected(problem string) func(*apisv1alpha2.APIExport) (bool, string) {
	return func(export *apisv1alpha2.APIExport) (bool, string) {
		condition := conditions.Get(export, identityv1alpha1.IdentityIntentApplied)
		if condition == nil || condition.Status != corev1.ConditionFalse {
			return false, "spec.identity is not reported as rejected"
		}
		return strings.Contains(condition.Message, problem), condition.Message
	}
}

// recoveredAt returns a check that the APIExport may serve its identity below the recovery with the counter.
func recoveredAt(counter int64) func(*apisv1alpha2.APIExport) (bool, string) {
	return func(export *apisv1alpha2.APIExport) (bool, string) {
		if ok, reason := identityValid(export); !ok {
			return false, reason
		}
		if export.Status.Identity == nil || export.Status.Identity.Recovery == nil {
			return false, "the export stores no recovery"
		}
		return export.Status.Identity.Recovery.Counter == counter, "the export stores another recovery"
	}
}

// pinnedAtRecovery returns a check that the APIBinding is bound and pinned the identity below the recovery with the counter.
func pinnedAtRecovery(counter int64) func(*apisv1alpha2.APIBinding) (bool, string) {
	return func(binding *apisv1alpha2.APIBinding) (bool, string) {
		if ok, reason := bound(binding); !ok {
			return false, reason
		}
		if !conditions.IsTrue(binding, apisv1alpha2.APIExportValid) {
			return false, "the APIExport is not accepted"
		}
		pin := binding.Status.BoundResources[0].IdentityPin
		if pin == nil || pin.RecoveryCounter != counter {
			return false, "the pin is not below the recovery yet"
		}
		return true, ""
	}
}

// eventuallyShard waits until the Shard object, as the root workspace shows it, passes the check.
func (c clients) eventuallyShard(t *testing.T, name string, check func(*corev1alpha1.Shard) (bool, string)) *corev1alpha1.Shard {
	t.Helper()

	var shard *corev1alpha1.Shard
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		var err error
		shard, err = c.kcp.Cluster(core.RootCluster.Path()).CoreV1alpha1().Shards().Get(t.Context(), name, metav1.GetOptions{})
		if err != nil {
			return false, err.Error()
		}
		return check(shard)
	}, wait.ForeverTestTimeout, 100*time.Millisecond, "Shard %s", name)
	return shard
}

// R2, F12, S12, S13, S14: a master key that signed two transitions forks its identity.
// Only a recovery signed by a platform key of the instance repairs it, and only the newest one counts.
//
//nolint:paralleltest // the serial suite runs one server at a time
func TestRecovery(t *testing.T) {
	framework.Suite(t, framework.SerialSuite)

	platform, retiring, attacker := newPlatformKey(t), newPlatformKey(t), newPlatformKey(t)

	server := newGatedServer(t)
	c := server.start(true, platformKeysFlag+writePlatformKeys(t, platform, retiring))
	cfg := server.config()

	t.Log("The shard publishes the digest of its platform keys")
	shard := c.eventuallyShard(t, corev1alpha1.RootShard, func(shard *corev1alpha1.Shard) (bool, string) {
		return conditions.IsTrue(shard, identityv1alpha1.PlatformKeysInSync), "the shard does not report its platform keys yet"
	})
	assert.Equal(t,
		identity.PlatformKeysDigest([]ed25519.PublicKey{identity.PublicKey(platform.key), identity.PublicKey(retiring.key)}),
		shard.Annotations[identityv1alpha1.PlatformKeysDigestAnnotation])

	group := framework.UniqueGroup(".recovery.identity.dev")
	orgPath := server.workspace(c, core.RootCluster.Path(), kcptesting.WithType(core.RootCluster.Path(), "organization"))
	ownerPath := server.workspace(c, orgPath)
	secondPath := server.workspace(c, orgPath)
	consumerPath := server.workspace(c, orgPath)
	clusterOf := func(path logicalcluster.Path) logicalcluster.Name {
		t.Helper()
		logicalCluster, err := c.kcp.Cluster(path).CoreV1alpha1().LogicalClusters().Get(t.Context(), corev1alpha1.LogicalClusterName, metav1.GetOptions{})
		require.NoError(t, err)
		return logicalcluster.From(logicalCluster)
	}
	owner := holders.APIExportReference(clusterOf(ownerPath), group)
	second := holders.APIExportReference(clusterOf(secondPath), group)

	t.Log("An identity whose master key is outside of kcp, with two holders and a consumer")
	outside := newOutsideKey(t)
	c.createSheriffsExport(t, ownerPath, group, &apisv1alpha2.Identity{
		HolderSpec: identityv1alpha1.HolderSpec{
			MasterKey: identity.PublicKey(outside.key),
			Statement: new(outside.statement(1, owner, second)),
		},
	})
	c.createExport(t, secondPath, group, &apisv1alpha2.Identity{
		HolderSpec: identityv1alpha1.HolderSpec{Hash: outside.hash},
	})
	c.eventuallyExport(t, ownerPath, group, identityValid)
	c.eventuallyExport(t, secondPath, group, identityValid)
	c.bind(t, ownerPath, group, consumerPath)
	c.eventuallyBinding(t, consumerPath, group, pinnedAtRecovery(0))
	createSheriff(t, cfg, consumerPath, group, "before-the-fork")

	// S12
	t.Log("A recovery signed with a key that is no platform key is refused")
	intruderKey, err := identity.GenerateMasterKey()
	require.NoError(t, err)
	c.patchExport(t, secondPath, group, identityPatch(t, map[string]any{
		"recovery": attacker.recovery(outside.hash, 1, identity.PublicKey(intruderKey), second),
	}))
	refused := c.eventuallyExport(t, secondPath, group, intentRejected("spec.identity.recovery: not signed by a platform key"))
	assert.Nil(t, refused.Status.Identity.Recovery)
	assert.True(t, conditions.IsTrue(refused, identityv1alpha1.IdentityValid), "the identity is as before")
	c.patchExport(t, secondPath, group, identityPatch(t, map[string]any{"recovery": nil}))

	// R2
	t.Log("The master key signs two transitions: the identity is forked and nobody serves it")
	firstBranch, err := identity.GenerateMasterKey()
	require.NoError(t, err)
	secondBranch, err := identity.GenerateMasterKey()
	require.NoError(t, err)
	c.patchExport(t, ownerPath, group, identityPatch(t, map[string]any{
		"statement": replaceStatement(t, outside.transition(2, firstBranch, owner, second)),
	}))
	c.patchExport(t, secondPath, group, identityPatch(t, map[string]any{
		"statement": replaceStatement(t, outside.transition(2, secondBranch, second)),
	}))
	for _, path := range []logicalcluster.Path{ownerPath, secondPath} {
		forked := c.eventuallyExport(t, path, group, identityIs(corev1.ConditionFalse, identityv1alpha1.IdentityForkReason))
		assert.Len(t, forked.Status.Identity.Evidence, 2, "both transitions are kept as evidence")
	}
	c.eventuallyBinding(t, consumerPath, group, notServed)

	// F12
	t.Log("The instance admin signs a recovery with the CLI: the identity starts again below a new master key")
	recovered := newOutsideKey(t)
	newCLI(t, server.running).mustRun(ownerPath, "recover", "apiexport", group,
		"--platform-key", writePrivateKey(t, platform.key),
		"--master-key", base64.StdEncoding.EncodeToString(identity.PublicKey(recovered.key)),
		"--member", owner.Cluster+"/"+group,
		"--member", second.Cluster+"/"+group,
	)
	for _, path := range []logicalcluster.Path{ownerPath, secondPath} {
		restored := c.eventuallyExport(t, path, group, recoveredAt(1))
		assert.Equal(t, outside.hash, restored.Status.IdentityHash, "a recovery does not change the identity hash")
		assert.Empty(t, restored.Status.Identity.Evidence)
		assert.Equal(t, []byte(identity.PublicKey(recovered.key)), restored.Status.Identity.Anchor)
	}
	t.Log("The identity view of the instance admin follows the recovery")
	adminClient, err := kcptesting.AdminWorkspaceClient(cfg)
	require.NoError(t, err)
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		entry, err := adminClient.AdminV1alpha1().APIIdentities().Get(t.Context(), outside.hash, metav1.GetOptions{})
		if err != nil {
			return false, err.Error()
		}
		return conditions.IsTrue(entry, adminv1alpha1.APIIdentityValid), fmt.Sprintf("conditions: %v", entry.Status.Conditions)
	}, wait.ForeverTestTimeout, 100*time.Millisecond, "APIIdentity %s", outside.hash)

	t.Log("The pin of the consumer moves to the recovery and its instances are served again")
	c.eventuallyBinding(t, consumerPath, group, pinnedAtRecovery(1))
	requireSheriff(t, cfg, consumerPath, group, "before-the-fork")

	// S13
	t.Log("A newer recovery replaces the first; the first does not come back")
	newest := newOutsideKey(t)
	c.patchExport(t, ownerPath, group, identityPatch(t, map[string]any{
		"recovery": platform.recovery(outside.hash, 2, identity.PublicKey(newest.key), owner),
	}))
	c.eventuallyExport(t, ownerPath, group, recoveredAt(2))
	c.eventuallyExport(t, secondPath, group, identityIs(corev1.ConditionFalse, identityv1alpha1.IdentityNotMemberReason))
	c.eventuallyBinding(t, consumerPath, group, pinnedAtRecovery(2))

	replayed := platform.recovery(outside.hash, 1, identity.PublicKey(recovered.key), owner, second)
	c.patchExport(t, secondPath, group, identityPatch(t, map[string]any{"recovery": replayed}))
	c.patchExport(t, secondPath, group, `{"metadata":{"annotations":{"replayed":"true"}}}`)
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		// The export is reconciled once more after the replay; what it stores must not move back.
		export, err := c.getExport(t.Context(), secondPath, group)
		if err != nil {
			return false, err.Error()
		}
		return export.Status.Identity != nil && export.Status.Identity.Recovery != nil, "the export stores no recovery"
	}, wait.ForeverTestTimeout, 100*time.Millisecond)
	require.Never(t, func() bool {
		ownerExport, err := c.getExport(t.Context(), ownerPath, group)
		if err != nil {
			return false
		}
		secondExport, err := c.getExport(t.Context(), secondPath, group)
		if err != nil {
			return false
		}
		return ownerExport.Status.Identity.Recovery.Counter != 2 ||
			!conditions.IsTrue(ownerExport, identityv1alpha1.IdentityValid) ||
			conditions.IsTrue(secondExport, identityv1alpha1.IdentityValid)
	}, 5*time.Second, 200*time.Millisecond, "the replayed recovery must not count")
	c.eventuallyBinding(t, consumerPath, group, pinnedAtRecovery(2))

	// S14
	t.Log("Restart without the second platform key: what the first signed stays, the removed key recovers nothing")
	c = server.start(true, platformKeysFlag+writePlatformKeys(t, platform))
	cfg = server.config()
	c.eventuallyExport(t, ownerPath, group, recoveredAt(2))
	requireSheriff(t, cfg, consumerPath, group, "before-the-fork")

	c.patchExport(t, ownerPath, group, identityPatch(t, map[string]any{
		"recovery": retiring.recovery(outside.hash, 3, identity.PublicKey(intruderKey), second),
	}))
	c.eventuallyExport(t, ownerPath, group, intentRejected("spec.identity.recovery: not signed by a platform key"))
	stays := c.eventuallyExport(t, ownerPath, group, recoveredAt(2))
	assert.Equal(t, []byte(identity.PublicKey(newest.key)), stays.Status.Identity.Anchor)
	c.eventuallyBinding(t, consumerPath, group, pinnedAtRecovery(2))
}

// F13: shards that accept different platform keys report each other.
//
//nolint:paralleltest // the serial suite runs one sharded server at a time
func TestPlatformKeysDifferBetweenShards(t *testing.T) {
	framework.Suite(t, framework.SerialSuite)

	rootKeys := writePlatformKeys(t, newPlatformKey(t))
	otherKeys := writePlatformKeys(t, newPlatformKey(t))

	server := framework.PrivateShardedKcpServer(t, 2,
		"--shard-identity-platform-keys-file="+rootKeys,
		"--identity-platform-keys-file-for-shard=1="+otherKeys,
	)
	c := newClients(t, server.BaseConfig(t))

	differs := func(other string) func(*corev1alpha1.Shard) (bool, string) {
		return func(shard *corev1alpha1.Shard) (bool, string) {
			condition := conditions.Get(shard, identityv1alpha1.PlatformKeysInSync)
			if condition == nil || condition.Status != corev1.ConditionFalse || condition.Reason != identityv1alpha1.PlatformKeysDifferReason {
				return false, "the shard does not report a difference"
			}
			return strings.Contains(condition.Message, other), condition.Message
		}
	}
	root := c.eventuallyShard(t, corev1alpha1.RootShard, differs(secondShard))
	other := c.eventuallyShard(t, secondShard, differs(corev1alpha1.RootShard))
	assert.NotEqual(t,
		root.Annotations[identityv1alpha1.PlatformKeysDigestAnnotation],
		other.Annotations[identityv1alpha1.PlatformKeysDigestAnnotation])
}
