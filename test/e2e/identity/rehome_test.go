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
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	tenancyv1alpha1 "github.com/kcp-dev/sdk/apis/tenancy/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	"github.com/kcp-dev/sdk/identity"
	kcptesting "github.com/kcp-dev/sdk/testing"

	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// rehoming is an identity with an owner on one shard and a member on another,
// ready for the owner to hand the authority over to the member.
type rehoming struct {
	c         clients
	hash      string
	oldHome   logicalcluster.Path
	newHome   logicalcluster.Path
	newHomeWS *tenancyv1alpha1.Workspace
	consumer  logicalcluster.Path
	// cowboy is the instance the consumer created before the handover.
	cowboy    types.UID
	successor identityv1alpha1.Successor
}

// newRehoming creates the two exports, each naming the other as member, and a consumer
// of the old one. With more than one shard the two exports live on different shards.
func newRehoming(t *testing.T) rehoming {
	t.Helper()
	return newRehomingOn(t, newClients(t, kcptesting.SharedKcpServer(t)))
}

// newRehomingOn creates the exports and the consumer of a rehoming on the server of c.
func newRehomingOn(t *testing.T, c clients) rehoming {
	t.Helper()

	newHomeOptions := []kcptesting.UnprivilegedWorkspaceOption{}
	for _, shard := range c.server.ShardNames() {
		if shard != corev1alpha1.RootShard {
			newHomeOptions = append(newHomeOptions, kcptesting.WithShard(shard))
			break
		}
	}
	r := rehoming{
		c:        c,
		oldHome:  c.newWorkspace(t, kcptesting.WithRootShard()),
		consumer: c.newWorkspace(t),
	}
	r.newHome, r.newHomeWS = c.newWorkspaceOn(t, newHomeOptions...)

	c.installSchema(t, r.oldHome)
	c.installSchema(t, r.newHome)
	c.createExport(t, r.oldHome, "cowboys", nil)
	r.hash = c.export(t, r.oldHome, "cowboys", identityValid).Status.IdentityHash
	c.bind(t, r.consumer, r.oldHome, "cowboys")
	r.cowboy = c.createCowboy(t, r.consumer, "luke")

	oldRef := c.reference(t, r.oldHome, "cowboys")
	newRef := c.reference(t, r.newHome, "cowboys")
	c.createExport(t, r.newHome, "cowboys", func(export *apisv1alpha2.APIExport) {
		export.Spec.Identity = &apisv1alpha2.Identity{}
		export.Spec.Identity.Hash = r.hash
		export.Spec.Identity.Members = []identityv1alpha1.HolderReference{oldRef}
	})
	c.update(t, r.oldHome, "cowboys", func(export *apisv1alpha2.APIExport) {
		export.Spec.Identity.Members = []identityv1alpha1.HolderReference{newRef}
	})

	// The digest of the successor key is read from the workspace of the successor itself.
	joined := c.export(t, r.newHome, "cowboys", func(export *apisv1alpha2.APIExport) (bool, string) {
		if ok, reason := identityValid(export); !ok {
			return false, reason
		}
		return export.Status.Identity.SuccessorKeyDigest != "", "the successor key is not published yet"
	})
	r.successor = identityv1alpha1.Successor{
		Holder:    newRef,
		KeyDigest: joined.Status.Identity.SuccessorKeyDigest,
	}
	return r
}

// handOver names the successor in the spec of the old export, as its owner does: with
// the CLI, which reads the key of the successor from the workspace of the successor.
func (r rehoming) handOver(t *testing.T) {
	t.Helper()
	_, err := r.c.cli(t, r.oldHome, "handover", "cowboys", "--successor-workspace="+r.newHome.String())
	require.NoError(t, err)
	handing := r.c.export(t, r.oldHome, "cowboys", func(export *apisv1alpha2.APIExport) (bool, string) {
		return export.Spec.Identity.Successor != nil, "the successor is not named"
	})
	require.Equal(t, r.successor, *handing.Spec.Identity.Successor)
}

// handedOver accepts an export whose last event commits to the key of the successor.
func (r rehoming) handedOver(export *apisv1alpha2.APIExport) (bool, string) {
	events := logOf(export).Events
	if len(events) == 0 {
		return false, "no log"
	}
	last := events[len(events)-1]
	if last.Rotate == nil {
		return false, "the last event is no rotate event"
	}
	for _, digest := range last.Rotate.NextKeyDigests {
		if digest == r.successor.KeyDigest {
			return true, ""
		}
	}
	return false, "the last event does not commit to the successor key"
}

// stallSuccessor takes the secret of the successor away, so that its controller neither
// stores events nor rotates. The returned function puts the secret back.
func (r rehoming) stallSuccessor(t *testing.T) func() {
	t.Helper()
	secrets := r.c.kube.Cluster(r.newHome).CoreV1().Secrets(secretNamespace)
	secret := r.c.secret(t, r.newHome, "cowboys")
	require.NoError(t, secrets.Delete(t.Context(), "cowboys", metav1.DeleteOptions{}))
	r.c.export(t, r.newHome, "cowboys", hasReason(apisv1alpha2.APIExportIdentityValid, apisv1alpha2.IdentityVerificationFailedReason))

	return func() {
		t.Helper()
		_, err := secrets.Create(t.Context(), &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "cowboys"},
			Data:       secret.Data,
		}, metav1.CreateOptions{})
		require.NoError(t, err)
	}
}

// TestRehoming covers F9: the authority over an identity moves to an export on another
// shard by one rotation, the old export is deleted, and the hash stays the same throughout.
func TestRehoming(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	r := newRehoming(t)
	c := r.c
	before := stateOf(t, c.export(t, r.oldHome, "cowboys", identityValid))

	t.Log("The old export hands over")
	r.handOver(t)

	t.Log("The successor takes over: it rotates and drops the reserve key of the old export")
	taken := c.export(t, r.newHome, "cowboys", func(export *apisv1alpha2.APIExport) (bool, string) {
		if ok, reason := identityValid(export); !ok {
			return false, reason
		}
		state, err := identity.Verify(export.Status.IdentityHash, logOf(export), identity.Platform{})
		if err != nil {
			return false, err.Error()
		}
		return state.Sequence == before.Sequence+2 && len(state.NextKeyDigests) == 1, "the successor has not rotated yet"
	})
	assert.Equal(t, r.hash, taken.Status.IdentityHash)
	state := stateOf(t, taken)
	assert.Equal(t, identity.ReferenceFromAPI(r.successor.Holder), state.Members[0], "the successor is the first member")
	assert.Len(t, state.Members, 2, "the old export stays a member until an event removes it")

	handover := logOf(taken).Events[before.Sequence+1]
	require.NotNil(t, handover.Rotate)
	assert.Contains(t, handover.Rotate.NextKeyDigests, r.successor.KeyDigest)
	assert.Len(t, handover.Rotate.NextKeyDigests, 2, "the handover event commits to the successor key and a reserve key")

	t.Log("The old export has no authority and no reserve key left")
	old := c.export(t, r.oldHome, "cowboys", func(export *apisv1alpha2.APIExport) (bool, string) {
		if ok, reason := hasEvents(int(before.Sequence) + 3)(export); !ok {
			return false, reason
		}
		return len(export.Finalizers) == 0, "the handover finalizer is still set"
	})
	assert.Equal(t, r.hash, old.Status.IdentityHash)
	require.Eventually(t, func() bool {
		secret := c.secret(t, r.oldHome, "cowboys")
		for _, digest := range handover.Rotate.NextKeyDigests {
			if _, held := secret.Data[identity.SecretKeyPrefix+digest]; held {
				return false
			}
		}
		return true
	}, wait.ForeverTestTimeout, pollInterval, "the old export deletes its reserve key once the successor rotated")

	t.Log("The old export is deleted")
	require.NoError(t, c.kcp.Cluster(r.oldHome).ApisV1alpha2().APIExports().Delete(t.Context(), "cowboys", metav1.DeleteOptions{}))
	require.Eventually(t, func() bool {
		_, err := c.kcp.Cluster(r.oldHome).ApisV1alpha2().APIExports().Get(t.Context(), "cowboys", metav1.GetOptions{})
		return apierrors.IsNotFound(err)
	}, wait.ForeverTestTimeout, pollInterval)

	t.Log("The identity lives on in its new home: same hash, valid, with authority")
	c.update(t, r.newHome, "cowboys", func(export *apisv1alpha2.APIExport) {
		export.Spec.Identity.Members = nil
	})
	home := c.export(t, r.newHome, "cowboys", hasEvents(int(before.Sequence)+4))
	assert.Equal(t, r.hash, home.Status.IdentityHash)
	assert.Equal(t, []identity.HolderReference{identity.ReferenceFromAPI(r.successor.Holder)}, stateOf(t, home).Members)

	newConsumer := c.newWorkspace(t)
	c.bind(t, newConsumer, r.newHome, "cowboys")
	c.createCowboy(t, newConsumer, "lucky")
	binding, err := c.kcp.Cluster(newConsumer).ApisV1alpha2().APIBindings().Get(t.Context(), "cowboys", metav1.GetOptions{})
	require.NoError(t, err)
	require.Len(t, binding.Status.BoundResources, 1)
	assert.Equal(t, r.hash, binding.Status.BoundResources[0].Schema.IdentityHash)
}

// TestRehomingHeld covers F19: an old export that is deleted right after the handover
// rotation stays until the status of the successor holds the handover event.
func TestRehomingHeld(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	r := newRehoming(t)
	c := r.c
	resume := r.stallSuccessor(t)

	r.handOver(t)
	handed := c.export(t, r.oldHome, "cowboys", r.handedOver)
	assert.Contains(t, handed.Finalizers, identityv1alpha1.HandoverFinalizer)
	handover, err := identity.Digest(logOf(handed).Events[len(logOf(handed).Events)-1])
	require.NoError(t, err)

	t.Log("Deleting the old export right after the handover rotation")
	require.NoError(t, c.kcp.Cluster(r.oldHome).ApisV1alpha2().APIExports().Delete(t.Context(), "cowboys", metav1.DeleteOptions{}))
	c.never(t, r.oldHome, "cowboys", func(export *apisv1alpha2.APIExport) bool {
		return export.DeletionTimestamp == nil
	}, "the old export is being deleted")
	held, err := c.kcp.Cluster(r.oldHome).ApisV1alpha2().APIExports().Get(t.Context(), "cowboys", metav1.GetOptions{})
	require.NoError(t, err, "the deletion is held while the successor does not store the handover event")
	assert.Contains(t, held.Finalizers, identityv1alpha1.HandoverFinalizer)

	t.Log("The successor stores the event, the old export goes")
	resume()
	require.Eventually(t, func() bool {
		_, err := c.kcp.Cluster(r.oldHome).ApisV1alpha2().APIExports().Get(t.Context(), "cowboys", metav1.GetOptions{})
		return apierrors.IsNotFound(err)
	}, wait.ForeverTestTimeout, pollInterval)

	successor := c.export(t, r.newHome, "cowboys", identityValid)
	assert.Equal(t, r.hash, successor.Status.IdentityHash)
	stored := false
	for _, event := range logOf(successor).Events {
		digest, err := identity.Digest(event)
		require.NoError(t, err)
		stored = stored || digest == handover
	}
	assert.True(t, stored, "the handover event survived the deletion of the export that wrote it")
}

// TestRehomingAbandoned covers F10: when the successor is deleted before it rotates,
// the old export rotates with its reserve key and keeps the authority.
func TestRehomingAbandoned(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	r := newRehoming(t)
	c := r.c
	r.stallSuccessor(t)

	r.handOver(t)
	handed := c.export(t, r.oldHome, "cowboys", r.handedOver)
	events := len(logOf(handed).Events)

	t.Log("The successor is deleted before it rotates")
	require.NoError(t, c.kcp.Cluster(r.newHome).ApisV1alpha2().APIExports().Delete(t.Context(), "cowboys", metav1.DeleteOptions{}))

	t.Log("The owner of the old export takes the handover back and asks for a rotation")
	c.update(t, r.oldHome, "cowboys", func(export *apisv1alpha2.APIExport) {
		export.Spec.Identity.Successor = nil
		export.Spec.Identity.Members = nil
	})
	c.never(t, r.oldHome, "cowboys", func(export *apisv1alpha2.APIExport) bool {
		return len(logOf(export).Events) != events
	}, "the old export does not take the authority back on its own")
	c.requestRotation(t, r.oldHome, "cowboys")

	recovered := c.export(t, r.oldHome, "cowboys", hasEvents(events+1))
	assert.Equal(t, r.hash, recovered.Status.IdentityHash)
	state := stateOf(t, recovered)
	assert.Equal(t, []identity.HolderReference{identity.ReferenceFromAPI(c.reference(t, r.oldHome, "cowboys"))}, state.Members)
	assert.Len(t, state.NextKeyDigests, 1)
	assert.NotContains(t, state.NextKeyDigests, r.successor.KeyDigest)
	c.export(t, r.oldHome, "cowboys", func(export *apisv1alpha2.APIExport) (bool, string) {
		return len(export.Finalizers) == 0, "the handover finalizer is still set"
	})

	t.Log("The old export keeps the authority and keeps serving")
	c.requestRotation(t, r.oldHome, "cowboys")
	c.export(t, r.oldHome, "cowboys", hasEvents(events+2))
	_, err := c.wildwest.WildwestV1alpha1().Cluster(r.consumer).Cowboys("default").Get(t.Context(), "luke", metav1.GetOptions{})
	require.NoError(t, err)
	assert.True(t, conditions.IsTrue(c.export(t, r.oldHome, "cowboys", identityValid), apisv1alpha2.APIExportIdentityValid))
}
