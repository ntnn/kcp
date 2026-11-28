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
	"crypto/rand"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	"github.com/kcp-dev/sdk/identity"
	kcptesting "github.com/kcp-dev/sdk/testing"
	kcptestinghelpers "github.com/kcp-dev/sdk/testing/helpers"

	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// adversary is the server the adversarial cases run against, with the instance
// admin that recovers what an attacker took.
type adversary struct {
	c clients
	// platformFiles are the flags that name the platform log and its key.
	platformFiles []string
	// logFile is the platform log every shard reads.
	logFile string
}

// otherShard returns the options that put a workspace on a shard that is not the root shard.
func (c clients) otherShard() []kcptesting.UnprivilegedWorkspaceOption {
	for _, shard := range c.server.ShardNames() {
		if shard != corev1alpha1.RootShard {
			return []kcptesting.UnprivilegedWorkspaceOption{kcptesting.WithShard(shard)}
		}
	}
	return nil
}

// recover gives the authority over the identity of the APIExport cowboys in the
// workspace back to it, as the instance admin does, and returns the recovery event.
func (a adversary) recover(t *testing.T, workspace logicalcluster.Path, extra ...string) identity.Event {
	t.Helper()
	_, err := a.c.cli(t, workspace, append(append([]string{"recover", "cowboys"}, a.platformFiles...), extra...)...)
	require.NoError(t, err)
	written := a.c.export(t, workspace, "cowboys", func(export *apisv1alpha2.APIExport) (bool, string) {
		return len(export.Spec.Identity.Recovery) > 0, "the recovery event is not in the spec"
	})
	events := identity.EventsFromAPI(written.Spec.Identity.Recovery)
	recovery := events[len(events)-1]
	require.NotNil(t, recovery.Recovery)
	return recovery
}

// notMember accepts an APIExport that is refused as no member of the identity it names.
var notMember = hasReason(apisv1alpha2.APIExportIdentityValid, identityv1alpha1.NotMemberReason)

// bindingReason accepts a binding whose APIExport is refused for the reason.
func bindingReason(reason string) func(*apisv1alpha2.APIBinding) (bool, string) {
	return func(binding *apisv1alpha2.APIBinding) (bool, string) {
		found := conditions.GetReason(binding, apisv1alpha2.APIExportValid)
		return found == reason, fmt.Sprintf("APIExportValid has reason %q", found)
	}
}

// neverRotates watches that an attacker that asks its APIExport to rotate gets no
// event into the log the victim stores.
func (a adversary) neverRotates(t *testing.T, attacker, victim logicalcluster.Path) {
	t.Helper()
	c := a.c
	events := len(logOf(c.export(t, victim, "cowboys", identityValid)).Events)
	c.update(t, attacker, "cowboys", func(export *apisv1alpha2.APIExport) {
		if export.Annotations == nil {
			export.Annotations = map[string]string{}
		}
		export.Annotations[identityv1alpha1.RotateAnnotation] = fmt.Sprint(events - 1)
	})
	c.never(t, victim, "cowboys", func(export *apisv1alpha2.APIExport) bool {
		return len(logOf(export).Events) != events || !conditions.IsTrue(export, apisv1alpha2.APIExportIdentityValid)
	}, "the attacker has no key the log commits to")
}

// TestAdversary covers the cases of the Security table that need an attacker with
// more than a workspace, and the accepted risks A1, A3 and A6 with their recovery:
// what the attacker gets, and that the victim serves again afterwards while the
// attacker is refused. A7 is S8: TestFork and TestRecovery.
//
//nolint:paralleltest // starts a sharded-test-server on fixed ports, see framework.PrivateShardedKcpServer.
func TestAdversary(t *testing.T) {
	framework.Suite(t, framework.SerialSuite)

	logFile := filepath.Join(t.TempDir(), "identity-platform-log.json")
	a := adversary{
		logFile:       logFile,
		platformFiles: []string{"--platform-log-file=" + logFile, "--platform-key-file=" + filepath.Join(t.TempDir(), "platform.key")},
	}
	_, err := runCLI(t, append([]string{"platform", "init"}, a.platformFiles...)...)
	require.NoError(t, err)
	a.c = newClients(t, framework.PrivateShardedKcpServer(t, 2, "--shard-identity-platform-log-file="+logFile))

	//nolint:paralleltest // The cases share one server and one platform log.
	t.Run("S2 a status is not written by a user", a.statusWrite)
	//nolint:paralleltest // The cases share one server and one platform log.
	t.Run("S21 a replica that claims an identity", a.replicaClaims)
	//nolint:paralleltest // The cases share one server and one platform log.
	t.Run("S22 S9 A6 a handover", a.handover)
	//nolint:paralleltest // The cases share one server and one platform log.
	t.Run("A1 S26 a leaked secret of a native identity", a.leakedSecret)
	//nolint:paralleltest // The cases share one server and one platform log.
	t.Run("A1 S26 a leaked key of a legacy identity", a.leakedLegacyKey)
	//nolint:paralleltest // The cases share one server and one platform log.
	t.Run("A3 a removed holder restored after every holder is gone", a.restoredHolder)
}

// statusWrite is S2: the log of an identity is public. An admin of a workspace that
// copies it into the status of an object of its own is denied, for both kinds.
func (a adversary) statusWrite(t *testing.T) {
	c := a.c
	victim := c.newWorkspace(t)
	c.installSchema(t, victim)
	c.createExport(t, victim, "cowboys", nil)
	owned := c.export(t, victim, "cowboys", identityValid)

	workspace := c.newWorkspace(t)
	framework.AdmitWorkspaceAccess(t.Context(), t, c.kube, workspace, []string{"user-1"}, nil, true)
	attacker := newClientsFor(t, c.server, framework.StaticTokenUserConfig("user-1", c.cfg))
	c.installSchema(t, workspace)
	c.installSheriffs(t, workspace, "pat")

	t.Log("The attacker is admin of its workspace: it creates objects that name the hash")
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		_, err := attacker.kcp.Cluster(workspace).ApisV1alpha2().APIExports().Create(t.Context(), &apisv1alpha2.APIExport{
			ObjectMeta: metav1.ObjectMeta{Name: "cowboys"},
			Spec: apisv1alpha2.APIExportSpec{Identity: &apisv1alpha2.Identity{
				HolderSpec: identityv1alpha1.HolderSpec{Hash: owned.Status.IdentityHash},
			}},
		}, metav1.CreateOptions{})
		return err == nil || apierrors.IsAlreadyExists(err), fmt.Sprintf("creating the APIExport: %v", err)
	}, wait.ForeverTestTimeout, pollInterval)
	_, err := attacker.kcp.Cluster(workspace).CacheV1alpha1().ClusterCachedResources().Create(t.Context(), &cachev1alpha1.ClusterCachedResource{
		ObjectMeta: metav1.ObjectMeta{Name: "sheriffs"},
		Spec: cachev1alpha1.ClusterCachedResourceSpec{
			GroupVersionResource: cachev1alpha1.GroupVersionResource(sheriffs),
			Identity: &cachev1alpha1.Identity{
				HolderSpec: identityv1alpha1.HolderSpec{Hash: owned.Status.IdentityHash},
			},
		},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	export := c.export(t, workspace, "cowboys", notMember)
	resource := c.cachedResource(t, workspace, "sheriffs", refused)

	t.Log("S2: it cannot write the status of either")
	export.Status.IdentityHash = owned.Status.IdentityHash
	export.Status.Identity = owned.Status.Identity.DeepCopy()
	conditions.MarkTrue(export, apisv1alpha2.APIExportIdentityValid)
	_, err = attacker.kcp.Cluster(workspace).ApisV1alpha2().APIExports().UpdateStatus(t.Context(), export, metav1.UpdateOptions{})
	require.True(t, apierrors.IsForbidden(err), "writing the status of an APIExport: %v", err)

	resource.Status.IdentityHash = owned.Status.IdentityHash
	resource.Status.Identity = owned.Status.Identity.DeepCopy()
	conditions.MarkTrue(resource, cachev1alpha1.ClusterCachedResourceIdentityValid)
	_, err = attacker.kcp.Cluster(workspace).CacheV1alpha1().ClusterCachedResources().UpdateStatus(t.Context(), resource, metav1.UpdateOptions{})
	require.True(t, apierrors.IsForbidden(err), "writing the status of a ClusterCachedResource: %v", err)

	t.Log("The attacker stays refused, the victim serves")
	assert.Empty(t, c.export(t, workspace, "cowboys", notMember).Status.IdentityHash)
	assert.Empty(t, c.cachedResource(t, workspace, "sheriffs", refused).Status.IdentityHash)
	c.export(t, victim, "cowboys", identityValid)
}

// replicaClaims is S21: an attacker that writes to the cache server makes the replica
// of its own APIExport claim the identity of the victim, log and conditions included.
// The shard of a consumer verifies the log, which does not name the attacker.
func (a adversary) replicaClaims(t *testing.T) {
	c := a.c
	victim := c.newWorkspace(t, kcptesting.WithRootShard())
	victimConsumer := c.newWorkspace(t, kcptesting.WithRootShard())
	c.installSchema(t, victim)
	c.createExport(t, victim, "cowboys", nil)
	owned := c.export(t, victim, "cowboys", identityValid)
	c.bind(t, victimConsumer, victim, "cowboys")
	uid := c.createCowboy(t, victimConsumer, "luke")

	// The attacker lives on another shard than the consumer it wants to serve: the
	// shard of the consumer knows the attacker only through the cache server.
	attacker, attackerWS := c.newWorkspaceOn(t, c.otherShard()...)
	consumer := c.newWorkspace(t, kcptesting.WithRootShard())
	c.installSchema(t, attacker)
	c.createExport(t, attacker, "cowboys", func(export *apisv1alpha2.APIExport) {
		export.Spec.Identity = &apisv1alpha2.Identity{}
		export.Spec.Identity.Hash = owned.Status.IdentityHash
	})
	c.export(t, attacker, "cowboys", notMember)
	c.createBinding(t, consumer, attacker, "cowboys")
	c.binding(t, consumer, "cowboys", exportNotValid)

	replica := c.newCacheReplica(t, attackerWS, attacker, "cowboys")
	claim := func() error {
		return replica.write(t.Context(), func(object *unstructured.Unstructured) error {
			status := map[string]any{
				"identityHash": owned.Status.IdentityHash,
				"conditions": []any{map[string]any{
					"type":               string(apisv1alpha2.APIExportIdentityValid),
					"status":             string(corev1.ConditionTrue),
					"lastTransitionTime": metav1.Now().UTC().Format("2006-01-02T15:04:05Z"),
				}},
			}
			identityStatus, err := runtime.DefaultUnstructuredConverter.ToUnstructured(owned.Status.Identity)
			if err != nil {
				return err
			}
			status["identity"] = identityStatus
			return unstructured.SetNestedField(object.Object, status, "status")
		})
	}

	t.Log("S21: the replica claims the hash, the log and a true condition; nothing is bound")
	require.Eventually(t, func() bool { return claim() == nil }, wait.ForeverTestTimeout, pollInterval)
	require.Never(t, func() bool {
		// The shard of the attacker writes its replica back, so the attacker writes again.
		_ = claim()
		binding, err := c.kcp.Cluster(consumer).ApisV1alpha2().APIBindings().Get(t.Context(), "cowboys", metav1.GetOptions{})
		return err != nil || len(binding.Status.BoundResources) > 0 || conditions.IsTrue(binding, apisv1alpha2.APIExportValid)
	}, settleTime, pollInterval, "a claim in a replica makes no member")

	t.Log("The victim serves")
	c.export(t, victim, "cowboys", identityValid)
	c.binding(t, victimConsumer, "cowboys", pinnedAt(0))
	c.requireCowboy(t, victimConsumer, "luke", uid)
}

// handover is S22, and S9 with A6. While an APIExport hands over, an attacker that
// writes to the cache server puts the digest of a key of its own into the replica of
// the successor: the old APIExport commits to the digest its owner read in the
// workspace of the successor. Then the reserve key of the old APIExport, copied before
// the successor took over, signs a second event next to the one of the successor.
func (a adversary) handover(t *testing.T) {
	c := a.c
	r := newRehomingOn(t, c)
	before := stateOf(t, c.export(t, r.oldHome, "cowboys", identityValid))
	uid := r.cowboy

	// The successor is held, so that the reserve key of the old APIExport stays
	// in its secret long enough to be copied.
	resume := r.stallSuccessor(t)

	t.Log("S22: the replica of the successor names the key of the attacker while the old APIExport hands over")
	attackerPublic, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	attackerDigest := identity.KeyDigest(attackerPublic)
	replica := c.newCacheReplica(t, r.newHomeWS, r.newHome, "cowboys")
	tamper := func() error {
		return replica.write(t.Context(), func(object *unstructured.Unstructured) error {
			return unstructured.SetNestedField(object.Object, attackerDigest, "status", "identity", "successorKeyDigest")
		})
	}
	require.Eventually(t, func() bool { return tamper() == nil }, wait.ForeverTestTimeout, pollInterval)
	r.handOver(t)
	var handing *apisv1alpha2.APIExport
	require.Eventually(t, func() bool {
		_ = tamper()
		export, err := c.kcp.Cluster(r.oldHome).ApisV1alpha2().APIExports().Get(t.Context(), "cowboys", metav1.GetOptions{})
		if err != nil {
			return false
		}
		handing = export
		handed, _ := r.handedOver(export)
		return handed
	}, wait.ForeverTestTimeout, pollInterval, "the old APIExport writes the handover event")
	handover := logOf(handing).Events[before.Sequence+1]
	assert.Contains(t, handover.Rotate.NextKeyDigests, r.successor.KeyDigest, "the event commits to the key read in the workspace of the successor")
	assert.NotContains(t, handover.Rotate.NextKeyDigests, attackerDigest)

	t.Log("A6: the attacker copies the reserve key of the old APIExport, then the successor takes over")
	keys, err := identity.ReadKeys(c.secret(t, r.oldHome, "cowboys"))
	require.NoError(t, err)
	reserve, held := keys.Committed(handover.Rotate.NextKeyDigests)
	require.True(t, held, "the old APIExport keeps a reserve key until the successor took over")
	resume()
	taken := c.export(t, r.newHome, "cowboys", func(export *apisv1alpha2.APIExport) (bool, string) {
		if ok, reason := identityValid(export); !ok {
			return false, reason
		}
		return len(logOf(export).Events) == int(before.Sequence)+3, "the successor has not rotated yet"
	})
	chain := logOf(taken).Events

	t.Log("S9: the reserve key signs a second event at the position of the event of the successor: a fork")
	previous, err := identity.Digest(handover)
	require.NoError(t, err)
	stolenNext, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	reservePublic, _ := reserve.Public().(ed25519.PublicKey)
	oldRef := identity.ReferenceFromAPI(c.reference(t, r.oldHome, "cowboys"))
	competing, err := identity.Sign(identity.Event{Rotate: &identity.Rotate{
		Version:        identity.FormatVersion,
		Algorithm:      identity.AlgorithmEd25519SHA256,
		Sequence:       before.Sequence + 2,
		Previous:       previous,
		PublicKey:      reservePublic,
		NextKeyDigests: []string{identity.KeyDigest(stolenNext)},
		Members:        []identity.HolderReference{oldRef},
	}}, reserve)
	require.NoError(t, err)
	// No user can write a status. The event reaches a holder the way it does for an
	// attacker that also has write access below the API.
	rootAdmin := newClientsFor(t, c.server, c.server.ShardSystemMasterBaseConfig(t, corev1alpha1.RootShard))
	rootAdmin.setLog(t, c.clusterName(t, r.oldHome), "cowboys", append(chain[:before.Sequence+2:before.Sequence+2], competing))
	forkedAfterHandover := func(export *apisv1alpha2.APIExport) (bool, string) {
		if ok, reason := hasReason(apisv1alpha2.APIExportIdentityValid, identityv1alpha1.ForkedReason)(export); !ok {
			return false, reason
		}
		return len(export.Status.Identity.Fork) == 2, "the status does not hold two competing events"
	}
	c.export(t, r.oldHome, "cowboys", forkedAfterHandover)
	c.export(t, r.newHome, "cowboys", forkedAfterHandover)
	c.binding(t, r.consumer, "cowboys", bindingReason(identityv1alpha1.NotMemberReason))
	c.requireCowboy(t, r.consumer, "luke", uid)

	t.Log("The instance admin recovers the identity to the successor: both serve, the fork is gone")
	recovery := a.recover(t, r.newHome)
	recovered := c.export(t, r.newHome, "cowboys", recoveredWith(t, recovery))
	assert.Equal(t, r.hash, recovered.Status.IdentityHash)
	assert.Empty(t, recovered.Status.Identity.Fork)
	old := c.export(t, r.oldHome, "cowboys", recoveredWith(t, recovery))
	assert.Empty(t, old.Status.Identity.Fork)
	c.binding(t, r.consumer, "cowboys", pinnedAt(before.Sequence+2))
	c.requireCowboy(t, r.consumer, "luke", uid)
}

// takenOver checks that the attacker has the identity to itself and the victim is refused.
func (a adversary) takenOver(t *testing.T, victim, attacker, consumer logicalcluster.Path) {
	t.Helper()
	c := a.c
	attackerRef := identity.ReferenceFromAPI(c.reference(t, attacker, "cowboys"))
	taken := c.export(t, attacker, "cowboys", func(export *apisv1alpha2.APIExport) (bool, string) {
		if ok, reason := identityValid(export); !ok {
			return false, reason
		}
		return len(logOf(export).Events) == 2, "the attacker has not rotated yet"
	})
	state := stateOf(t, taken)
	assert.Equal(t, []identity.HolderReference{attackerRef}, state.Members, "the attacker names itself and nobody else")
	assert.Empty(t, state.SharedMemberKey, "and stops the secret from making members")
	c.export(t, victim, "cowboys", notMember)
	c.binding(t, consumer, "cowboys", bindingReason(identityv1alpha1.NotMemberReason))
}

// givenBack checks that the victim serves its identity again with the recovery event,
// its consumer follows, and the attacker is refused whatever it asks for.
func (a adversary) givenBack(t *testing.T, hash string, recovery identity.Event, victim, attacker, consumer logicalcluster.Path) {
	t.Helper()
	c := a.c
	recovered := c.export(t, victim, "cowboys", recoveredWith(t, recovery))
	assert.Equal(t, hash, recovered.Status.IdentityHash, "the hash is the same through takeover and recovery")
	victimRef := identity.ReferenceFromAPI(c.reference(t, victim, "cowboys"))
	assert.Equal(t, []identity.HolderReference{victimRef}, stateWith(t, recovered, a.logFile).Members)
	c.export(t, attacker, "cowboys", notMember)
	c.binding(t, consumer, "cowboys", pinnedAt(recovery.Recovery.Sequence))

	// S26: the recovery commits to a key generated after the leak.
	a.neverRotates(t, attacker, victim)
}

// leakedSecret is A1 for a native identity: a copy of the secret has the next key.
// The attacker rotates with it and names only itself. A recovery gives the identity
// back, and the copy of the secret is of no use afterwards (S26).
func (a adversary) leakedSecret(t *testing.T) {
	c := a.c
	victim := c.newWorkspace(t, kcptesting.WithRootShard())
	consumer := c.newWorkspace(t)
	c.installSchema(t, victim)
	c.createExport(t, victim, "cowboys", nil)
	hash := c.export(t, victim, "cowboys", identityValid).Status.IdentityHash
	c.bind(t, consumer, victim, "cowboys")
	uid := c.createCowboy(t, consumer, "luke")

	t.Log("A1: the secret leaks; the attacker is a member with it, rotates and names only itself")
	attacker := c.newWorkspace(t, c.otherShard()...)
	c.installSchema(t, attacker)
	c.copySecret(t, victim, attacker, "cowboys")
	c.createExport(t, attacker, "cowboys", withSecret)
	c.export(t, attacker, "cowboys", identityValid)
	c.update(t, attacker, "cowboys", func(export *apisv1alpha2.APIExport) {
		export.Spec.Identity.RevokeSharedSecret = true
		export.Annotations = map[string]string{identityv1alpha1.RotateAnnotation: "0"}
	})
	a.takenOver(t, victim, attacker, consumer)
	c.requireCowboy(t, consumer, "luke", uid)

	t.Log("The instance admin recovers the identity to the victim")
	recovery := a.recover(t, victim)
	a.givenBack(t, hash, recovery, victim, attacker, consumer)
	c.requireCowboy(t, consumer, "luke", uid)
}

// leakedLegacyKey is A1 for a legacy identity: the legacy key derives the first next
// key, so whoever has it rotates before the owner did and locks the owner out.
func (a adversary) leakedLegacyKey(t *testing.T) {
	const key = "a legacy key that leaks"
	c := a.c
	victim := c.newWorkspace(t, kcptesting.WithRootShard())
	consumer := c.newWorkspace(t)
	c.installSchema(t, victim)
	c.createLegacySecret(t, victim, "cowboys", key)
	c.createExport(t, victim, "cowboys", withLegacySecret)
	hash := c.export(t, victim, "cowboys", settledLegacy).Status.IdentityHash
	c.bind(t, consumer, victim, "cowboys")
	uid := c.createCowboy(t, consumer, "luke")

	t.Log("A1: the legacy key leaks before the owner rotated; the attacker rotates first and names only itself")
	attacker := c.newWorkspace(t, c.otherShard()...)
	c.installSchema(t, attacker)
	c.createLegacySecret(t, attacker, "cowboys", key)
	c.createExport(t, attacker, "cowboys", func(export *apisv1alpha2.APIExport) {
		withLegacySecret(export)
		export.Spec.Identity.RevokeSharedSecret = true
	})
	a.takenOver(t, victim, attacker, consumer)
	c.requireCowboy(t, consumer, "luke", uid)

	t.Log("The instance admin recovers the identity to the victim")
	recovery := a.recover(t, victim)
	a.givenBack(t, hash, recovery, victim, attacker, consumer)
	assert.Equal(t, identity.KindCertified, stateWith(t, c.export(t, victim, "cowboys", identityValid), a.logFile).Kind,
		"the recovery ties the legacy hash to its log")
	c.requireCowboy(t, consumer, "luke", uid)
}

// restoredHolder is A3: a holder that was removed from an identity is restored from a
// backup after every holder of the identity is gone. Nothing is left that knows the
// later events: a consumer without a pin accepts it, a consumer with a pin refuses it.
// A recovery to a new holder of the owner ends it.
func (a adversary) restoredHolder(t *testing.T) {
	c := a.c
	owner := c.newWorkspace(t, kcptesting.WithRootShard())
	member, memberWS := c.newWorkspaceOn(t, c.otherShard()...)
	pinned := c.newWorkspace(t)
	c.installSchema(t, owner)
	c.installSchema(t, member)
	c.createExport(t, owner, "cowboys", nil)
	hash := c.export(t, owner, "cowboys", identityValid).Status.IdentityHash
	joining := func(export *apisv1alpha2.APIExport) {
		export.Spec.Identity = &apisv1alpha2.Identity{}
		export.Spec.Identity.Hash = hash
	}
	c.createExport(t, member, "cowboys", joining)
	memberRef := c.reference(t, member, "cowboys")
	c.update(t, owner, "cowboys", func(export *apisv1alpha2.APIExport) {
		export.Spec.Identity.Members = []identityv1alpha1.HolderReference{memberRef}
	})
	backup := logOf(c.export(t, member, "cowboys", identityValid)).Events
	require.Len(t, backup, 2)
	c.bind(t, pinned, member, "cowboys")
	uid := c.createCowboy(t, pinned, "lucky")
	c.binding(t, pinned, "cowboys", pinnedAt(1))

	t.Log("The owner removes the member; its consumer keeps following the log")
	c.update(t, owner, "cowboys", func(export *apisv1alpha2.APIExport) {
		export.Spec.Identity.Members = nil
	})
	c.export(t, member, "cowboys", notMember)
	c.binding(t, pinned, "cowboys", func(binding *apisv1alpha2.APIBinding) (bool, string) {
		if ok, reason := bindingReason(identityv1alpha1.NotMemberReason)(binding); !ok {
			return false, reason
		}
		pin := binding.Status.BoundResources[0].IdentityPin
		return pin != nil && pin.Sequence == 2, fmt.Sprintf("the pin is %v", pin)
	})

	t.Log("Every holder of the identity is deleted")
	for _, path := range []logicalcluster.Path{member, owner} {
		require.NoError(t, c.kcp.Cluster(path).ApisV1alpha2().APIExports().Delete(t.Context(), "cowboys", metav1.DeleteOptions{}))
		kcptestinghelpers.Eventually(t, func() (bool, string) {
			_, err := c.kcp.Cluster(path).ApisV1alpha2().APIExports().Get(t.Context(), "cowboys", metav1.GetOptions{})
			return apierrors.IsNotFound(err), fmt.Sprintf("the APIExport is not gone: %v", err)
		}, wait.ForeverTestTimeout, pollInterval)
	}

	t.Log("A3: the removed member is restored with the log from before its removal and serves")
	c.createExport(t, member, "cowboys", joining)
	// The replica of a deleted holder stays in the cache server for a moment and
	// still tells of the removal. The attacker waits until nothing knows the log.
	c.export(t, member, "cowboys", func(export *apisv1alpha2.APIExport) (bool, string) {
		message := conditions.GetMessage(export, apisv1alpha2.APIExportIdentityValid)
		return strings.Contains(message, "no log of identity"), message
	})
	// A backup restores below the API: no user can write a status.
	c.shardAdmin(t, memberWS).setLog(t, c.clusterName(t, member), "cowboys", backup)
	restored := c.export(t, member, "cowboys", identityValid)
	assert.Equal(t, hash, restored.Status.IdentityHash)

	t.Log("A3: a consumer without a pin binds it, the consumer with a pin refuses it")
	unpinned := c.newWorkspace(t)
	c.bind(t, unpinned, member, "cowboys")
	c.binding(t, unpinned, "cowboys", pinnedAt(1))
	c.binding(t, pinned, "cowboys", pinRefused)
	c.requireCowboy(t, pinned, "lucky", uid)

	t.Log("The owner creates a new APIExport that joins; the instance admin recovers the identity to it")
	home := c.newWorkspace(t, kcptesting.WithRootShard())
	c.installSchema(t, home)
	c.createExport(t, home, "cowboys", joining)
	c.export(t, home, "cowboys", func(export *apisv1alpha2.APIExport) (bool, string) {
		return export.Status.Identity != nil && export.Status.Identity.SuccessorKeyDigest != "", "no successor key is published yet"
	})
	recovery := a.recover(t, home, "--log-workspace="+member.String())
	recovered := c.export(t, home, "cowboys", recoveredWith(t, recovery))
	assert.Equal(t, hash, recovered.Status.IdentityHash)
	assert.Equal(t, int64(2), recovery.Recovery.Sequence, "the recovery replaces the event the backup does not have")

	t.Log("The restored member is refused, also by the consumer that bound it; the owner serves")
	c.export(t, member, "cowboys", notMember)
	c.binding(t, unpinned, "cowboys", bindingReason(identityv1alpha1.NotMemberReason))
	consumer := c.newWorkspace(t)
	c.bind(t, consumer, home, "cowboys")
	c.binding(t, consumer, "cowboys", pinnedAt(2))
	c.createCowboy(t, consumer, "luke")
	c.requireCowboy(t, pinned, "lucky", uid)
}
