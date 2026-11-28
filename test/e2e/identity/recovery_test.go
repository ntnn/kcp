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
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"

	adminv1alpha1 "github.com/kcp-dev/sdk/apis/admin/v1alpha1"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	"github.com/kcp-dev/sdk/identity"

	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// setRecovery puts events into spec.identity.recovery of the first APIExport.
// The spec also names the second APIExport as member, as the recovery events of the
// tests do: the holder a recovery commits to acts on its spec again, and members that
// differ from those of the recovery event would make it rotate at once.
func (c clients) setRecovery(t *testing.T, s shared, events ...identity.Event) {
	t.Helper()
	second := c.reference(t, s.second, "cowboys")
	c.update(t, s.first, "cowboys", func(export *apisv1alpha2.APIExport) {
		export.Spec.Identity.Recovery = identity.EventsToAPI(events)
		export.Spec.Identity.Members = []identityv1alpha1.HolderReference{second}
	})
}

// recoveredWith accepts an APIExport that serves its identity with a log
// whose last event is the recovery event.
func recoveredWith(t *testing.T, recovery identity.Event) func(*apisv1alpha2.APIExport) (bool, string) {
	t.Helper()
	wanted, err := identity.Digest(recovery)
	require.NoError(t, err)
	return func(export *apisv1alpha2.APIExport) (bool, string) {
		if ok, reason := identityValid(export); !ok {
			return false, reason
		}
		events := logOf(export).Events
		last, err := identity.Digest(events[len(events)-1])
		if err != nil {
			return false, err.Error()
		}
		return last == wanted, fmt.Sprintf("the log has %d events and does not end with the recovery event", len(events))
	}
}

// TestRecovery covers F14, S13 and S15: a recovery event restores a forked identity
// once the platform log seals it, not before; and a log from before the recovery
// sealed last is refused.
//
//nolint:paralleltest // starts a sharded-test-server on fixed ports, see framework.PrivateShardedKcpServer.
func TestRecovery(t *testing.T) {
	framework.Suite(t, framework.SerialSuite)

	file := filepath.Join(t.TempDir(), "identity-platform-log.json")
	c := newClients(t, framework.PrivateShardedKcpServer(t, 2, "--shard-identity-platform-log-file="+file))
	s := newSharedOn(t, c)
	firstRef, secondRef := c.reference(t, s.first, "cowboys"), c.reference(t, s.second, "cowboys")
	firstVW := c.virtualWorkspace(t, s.first, "cowboys", s.consumerWS[0])
	secondVW := c.virtualWorkspace(t, s.second, "cowboys", s.consumerWS[1])

	t.Log("The identity forks")
	s.fork(t)

	t.Log("S13: a recovery event without a seal in the platform log is not applied")
	spare := c.export(t, s.first, "cowboys", forked).Status.Identity.SuccessorKeyDigest
	require.NotEmpty(t, spare)
	recovery := recoveryFor(t, s.inception, spare, firstRef, secondRef)
	c.setRecovery(t, s, recovery)
	c.never(t, s.first, "cowboys", func(export *apisv1alpha2.APIExport) bool {
		return len(logOf(export).Events) != 1 || conditions.IsTrue(export, apisv1alpha2.APIExportIdentityValid)
	}, "an unsealed recovery event changes nothing")

	t.Log("S13: neither is it with a platform log that seals something else")
	platform := newPlatformLog(t)
	other := recoveryFor(t, s.inception, spare, secondRef)
	platform.seal(recoverySealFor(t, s.hash, other))
	platform.write(file)
	for _, shard := range c.server.ShardNames() {
		c.shardStatus(t, shard, platform.publishes(""))
	}
	// The platform log seals a recovery the log does not hold: the identity stays invalid.
	c.never(t, s.first, "cowboys", func(export *apisv1alpha2.APIExport) bool {
		return conditions.IsTrue(export, apisv1alpha2.APIExportIdentityValid)
	}, "a seal for another recovery event does not authorise this one")

	t.Log("F14: the platform log seals the recovery event, the identity is valid again on both shards")
	platform.seal(recoverySealFor(t, s.hash, recovery))
	platform.write(file)
	first := c.export(t, s.first, "cowboys", recoveredWith(t, recovery))
	second := c.export(t, s.second, "cowboys", recoveredWith(t, recovery))
	assert.Equal(t, s.hash, first.Status.IdentityHash, "the hash stays the same through a recovery")
	assert.Empty(t, first.Status.Identity.Fork)
	assert.Empty(t, second.Status.Identity.Fork)
	c.adminView(t, s.hash, func(entry *adminv1alpha1.APIIdentity) (bool, string) {
		return conditions.IsTrue(entry, adminv1alpha1.APIIdentityValid), "the view does not say Valid yet"
	})

	t.Log("F14: the bindings of both holders move their pin to the recovery")
	for _, consumer := range s.consumers {
		bound := c.binding(t, consumer, "cowboys", pinnedAt(1))
		assert.Equal(t, int64(2), bound.Status.BoundResources[0].IdentityPin.PlatformSequence,
			"the pin names the seal of the recovery in the platform log")
	}
	for name, virtualWorkspace := range map[string]func() ([]string, error){
		"luke":  func() ([]string, error) { return cowboysThrough(t, firstVW) },
		"lucky": func() ([]string, error) { return cowboysThrough(t, secondVW) },
	} {
		require.EventuallyWithT(t, func(collect *assert.CollectT) {
			names, err := virtualWorkspace()
			require.NoError(collect, err)
			assert.Contains(collect, names, name)
		}, wait.ForeverTestTimeout, pollInterval, "both virtual workspaces serve again")
	}

	t.Log("F14: the holder the recovery committed to has authority again")
	c.requestRotation(t, s.first, "cowboys")
	rotated := c.export(t, s.first, "cowboys", hasEvents(3))

	t.Log("S15: after a newer recovery a log that ends with the older one is refused")
	require.NoError(t, c.kcp.Cluster(s.second).ApisV1alpha2().APIExports().Delete(t.Context(), "cowboys", metav1.DeleteOptions{}))
	require.Eventually(t, func() bool {
		_, err := c.kcp.Cluster(s.second).ApisV1alpha2().APIExports().Get(t.Context(), "cowboys", metav1.GetOptions{})
		return apierrors.IsNotFound(err)
	}, wait.ForeverTestTimeout, pollInterval)

	older := logOf(rotated).Events
	spare = c.export(t, s.first, "cowboys", func(export *apisv1alpha2.APIExport) (bool, string) {
		digest := export.Status.Identity.SuccessorKeyDigest
		return digest != "" && digest != spare, "the next spare key is not published yet"
	}).Status.Identity.SuccessorKeyDigest
	newer := recoveryFor(t, older[len(older)-1], spare, firstRef, secondRef)
	platform.seal(recoverySealFor(t, s.hash, newer))
	platform.write(file)
	c.setRecovery(t, s, newer)
	c.export(t, s.first, "cowboys", recoveredWith(t, newer))

	// The newer recovery event leaves the spec, so that the holder cannot take it in
	// again, and the holder is restored with the log it had before.
	c.setRecovery(t, s)
	rootAdmin := newClientsFor(t, c.server, c.server.RootShardSystemMasterBaseConfig(t))
	firstCluster := c.clusterName(t, s.first)
	require.Eventually(t, func() bool {
		export, err := c.kcp.Cluster(s.first).ApisV1alpha2().APIExports().Get(t.Context(), "cowboys", metav1.GetOptions{})
		if err != nil {
			return false
		}
		// The replica of the deleted holder may still supply the newer event for a moment.
		if len(logOf(export).Events) != len(older) {
			rootAdmin.setLog(t, firstCluster, "cowboys", older)
			return false
		}
		refused, _ := hasReason(apisv1alpha2.APIExportIdentityValid, identityv1alpha1.LogInvalidReason)(export)
		return refused
	}, wait.ForeverTestTimeout, 10*pollInterval, "the log from before the newer recovery is refused")
	require.Eventually(t, func() bool {
		_, err := cowboysThrough(t, firstVW)
		return err != nil
	}, wait.ForeverTestTimeout, pollInterval, "an identity with a replayed log is not served")
	c.binding(t, s.consumers[0], "cowboys", exportNotValid)

	t.Log("The newer recovery event comes back, the identity is valid again")
	c.setRecovery(t, s, newer)
	c.export(t, s.first, "cowboys", recoveredWith(t, newer))
}

// TestPlatformLogFiles covers A8, F21 and S14: a shard with an older platform log file
// does not apply the newer seals; shards whose files diverge report it; and a second
// event signed by a used platform key forks the platform log, after which nothing
// sealed at or after the fork is applied.
//
//nolint:paralleltest // starts a sharded-test-server on fixed ports, see framework.PrivateShardedKcpServer.
func TestPlatformLogFiles(t *testing.T) {
	framework.Suite(t, framework.SerialSuite)

	dir := t.TempDir()
	rootFile, otherFile := filepath.Join(dir, "root.json"), filepath.Join(dir, "shard-1.json")
	c := newClients(t, framework.PrivateShardedKcpServer(t, 2,
		"--shard0-identity-platform-log-file="+rootFile,
		"--shard1-identity-platform-log-file="+otherFile,
	))
	s := newSharedOn(t, c)
	firstRef, secondRef := c.reference(t, s.first, "cowboys"), c.reference(t, s.second, "cowboys")

	t.Log("The identity forks and the platform log seals a recovery, in the file of the root shard only")
	s.fork(t)
	spare := c.export(t, s.first, "cowboys", forked).Status.Identity.SuccessorKeyDigest
	recovery := recoveryFor(t, s.inception, spare, firstRef, secondRef)
	platform := newPlatformLog(t)
	platform.write(otherFile)
	c.shardStatus(t, "shard-1", platform.publishes(""))
	platform.seal(recoverySealFor(t, s.hash, recovery))
	platform.write(rootFile)
	c.setRecovery(t, s, recovery)

	t.Log("A8: the shard with the newer file applies the recovery, the shard with the older file does not")
	c.export(t, s.first, "cowboys", recoveredWith(t, recovery))
	c.shardStatus(t, corev1alpha1.RootShard, platform.publishes(""))
	c.never(t, s.second, "cowboys", func(export *apisv1alpha2.APIExport) bool {
		return conditions.IsTrue(export, apisv1alpha2.APIExportIdentityValid)
	}, "the holder on the shard with the older platform log file stays invalid")
	c.shardStatus(t, "shard-1", consistentWith(""))

	t.Log("A8: the older file is updated, the recovery is applied there too")
	platform.write(otherFile)
	c.export(t, s.second, "cowboys", recoveredWith(t, recovery))
	c.shardStatus(t, "shard-1", platform.publishes(""))

	t.Log("F21: the files get different events at one position, both shards report it")
	recovered := c.export(t, s.first, "cowboys", recoveredWith(t, recovery))
	events := logOf(recovered).Events
	next := c.export(t, s.first, "cowboys", func(export *apisv1alpha2.APIExport) (bool, string) {
		digest := export.Status.Identity.SuccessorKeyDigest
		return digest != "" && digest != spare, "the next spare key is not published yet"
	}).Status.Identity.SuccessorKeyDigest
	newer := recoveryFor(t, events[len(events)-1], next, firstRef, secondRef)
	// A stolen platform key signs a second event at the position of the honest one.
	stolen, _ := platform.event(recoverySealFor(t, s.hash, recoveryFor(t, events[len(events)-1], next, secondRef)))
	platform.write(otherFile, stolen)
	platform.seal(recoverySealFor(t, s.hash, newer))
	platform.write(rootFile)

	c.shardStatus(t, corev1alpha1.RootShard, platform.publishes(corev1alpha1.ShardIdentityPlatformLogDivergedReason))
	c.shardStatus(t, "shard-1", consistentWith(corev1alpha1.ShardIdentityPlatformLogDivergedReason))

	t.Log("The root shard applies the newer recovery its file seals")
	c.setRecovery(t, s, newer)
	c.export(t, s.first, "cowboys", recoveredWith(t, newer))

	t.Log("S14: both events in one file are a fork of the platform log: nothing sealed at or after it is applied")
	platform.write(rootFile, stolen)
	c.shardStatus(t, corev1alpha1.RootShard, func(shard *corev1alpha1.Shard) (bool, string) {
		published := shard.Status.IdentityPlatformLog
		if published == nil || !published.Forked {
			return false, "the shard does not publish the fork"
		}
		return consistentWith(corev1alpha1.ShardIdentityPlatformLogForkedReason)(shard)
	})
	c.export(t, s.first, "cowboys", func(export *apisv1alpha2.APIExport) (bool, string) {
		for _, event := range logOf(export).Events {
			if event.Recovery != nil && event.Recovery.Sequence == newer.Recovery.Sequence {
				return false, "the recovery sealed at the fork is still in the log"
			}
		}
		return true, ""
	})
	fallen := c.export(t, s.first, "cowboys", recoveredWith(t, recovery))
	assert.Equal(t, s.hash, fallen.Status.IdentityHash, "the recovery sealed before the fork still holds")
}
