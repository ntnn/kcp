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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/wait"

	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	kcptesting "github.com/kcp-dev/sdk/testing"

	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// exportNotValid accepts a binding whose APIExport is not valid.
func exportNotValid(binding *apisv1alpha2.APIBinding) (bool, string) {
	condition := conditions.Get(binding, apisv1alpha2.APIExportValid)
	if condition == nil {
		return false, "APIExportValid is not set"
	}
	return condition.Status == corev1.ConditionFalse, fmt.Sprintf("APIExportValid is %s with reason %q", condition.Status, condition.Reason)
}

// TestMembers covers F6, F7, S1 and S4: an APIExport that names the hash of an identity
// is neither bound nor served; it serves the identity once the log names it, next to
// the first holder; and it stops being served once it is removed.
func TestMembers(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	c := newClients(t, kcptesting.SharedKcpServer(t))
	owner := c.newWorkspace(t)
	joiner := c.newWorkspace(t)
	ownerConsumer, ownerConsumerWS := c.newWorkspaceOn(t)
	joinerConsumer, joinerConsumerWS := c.newWorkspaceOn(t)

	c.installSchema(t, owner)
	c.installSchema(t, joiner)
	c.createExport(t, owner, "cowboys", nil)
	hash := c.export(t, owner, "cowboys", identityValid).Status.IdentityHash
	c.bind(t, ownerConsumer, owner, "cowboys")
	ownerCowboy := c.createCowboy(t, ownerConsumer, "luke")

	ownerVW := c.virtualWorkspace(t, owner, "cowboys", ownerConsumerWS)
	joinerVW := c.virtualWorkspace(t, joiner, "cowboys", joinerConsumerWS)
	ownerVWOnJoinerShard := c.virtualWorkspace(t, owner, "cowboys", joinerConsumerWS)

	t.Log("S1: an APIExport that names the hash is no member")
	c.createExport(t, joiner, "cowboys", func(export *apisv1alpha2.APIExport) {
		export.Spec.Identity = &apisv1alpha2.Identity{}
		export.Spec.Identity.Hash = hash
	})
	joined := c.export(t, joiner, "cowboys", hasReason(apisv1alpha2.APIExportIdentityValid, identityv1alpha1.NotMemberReason))
	assert.Empty(t, joined.Status.IdentityHash, "it does not get the hash in its status")

	t.Log("S1: it is not bound")
	c.createBinding(t, joinerConsumer, joiner, "cowboys")
	c.binding(t, joinerConsumer, "cowboys", exportNotValid)
	require.Never(t, func() bool {
		binding := c.binding(t, joinerConsumer, "cowboys", func(*apisv1alpha2.APIBinding) (bool, string) { return true, "" })
		return len(binding.Status.BoundResources) > 0
	}, settleTime, pollInterval, "nothing is bound under the identity of somebody else")

	t.Log("S1: its virtual workspace serves nothing")
	_, err := cowboysThrough(t, joinerVW)
	require.Error(t, err)

	t.Log("F6: the owner names it, both serve one identity")
	joinerRef := c.reference(t, joiner, "cowboys")
	c.update(t, owner, "cowboys", func(export *apisv1alpha2.APIExport) {
		export.Spec.Identity.Members = []identityv1alpha1.HolderReference{joinerRef}
	})
	joined = c.export(t, joiner, "cowboys", identityValid)
	assert.Equal(t, hash, joined.Status.IdentityHash)
	assert.Equal(t, int64(1), stateOf(t, joined).Sequence, "naming a member rotates once")
	assert.Equal(t, hash, c.export(t, owner, "cowboys", hasEvents(2)).Status.IdentityHash)

	c.binding(t, joinerConsumer, "cowboys", func(binding *apisv1alpha2.APIBinding) (bool, string) {
		return conditions.IsTrue(binding, apisv1alpha2.InitialBindingCompleted), "not bound yet"
	})
	joinerCowboy := c.createCowboy(t, joinerConsumer, "lucky")
	bound := c.binding(t, joinerConsumer, "cowboys", func(*apisv1alpha2.APIBinding) (bool, string) { return true, "" })
	require.Len(t, bound.Status.BoundResources, 1)
	assert.Equal(t, hash, bound.Status.BoundResources[0].Schema.IdentityHash, "both exports store under one identity")

	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		names, err := cowboysThrough(t, joinerVW)
		require.NoError(collect, err)
		assert.Contains(collect, names, "lucky")
	}, wait.ForeverTestTimeout, pollInterval, "the virtual workspace of the member serves")
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		names, err := cowboysThrough(t, ownerVW)
		require.NoError(collect, err)
		assert.Contains(collect, names, "luke")
	}, wait.ForeverTestTimeout, pollInterval, "the virtual workspace of the owner serves")

	t.Log("F7, S4: the owner removes it, it stops being served")
	c.update(t, owner, "cowboys", func(export *apisv1alpha2.APIExport) {
		export.Spec.Identity.Members = nil
	})
	removed := c.export(t, joiner, "cowboys", hasReason(apisv1alpha2.APIExportIdentityValid, identityv1alpha1.NotMemberReason))
	assert.Equal(t, hash, removed.Status.IdentityHash, "the hash in a status never changes")
	require.Eventually(t, func() bool {
		_, err := cowboysThrough(t, joinerVW)
		return err != nil
	}, wait.ForeverTestTimeout, pollInterval, "the virtual workspace of the removed member stops serving")
	c.binding(t, joinerConsumer, "cowboys", func(binding *apisv1alpha2.APIBinding) (bool, string) {
		reason := conditions.GetReason(binding, apisv1alpha2.APIExportValid)
		return reason == identityv1alpha1.NotMemberReason, fmt.Sprintf("APIExportValid has reason %q", reason)
	})

	t.Log("F7: the other holder keeps serving")
	c.export(t, owner, "cowboys", hasEvents(3))
	c.requireCowboy(t, ownerConsumer, "luke", ownerCowboy)
	names, err := cowboysThrough(t, ownerVW)
	require.NoError(t, err)
	assert.Contains(t, names, "luke")

	t.Log("The data the removed member served stays with the identity")
	c.requireCowboy(t, joinerConsumer, "lucky", joinerCowboy)
	names, err = cowboysThrough(t, ownerVWOnJoinerShard)
	require.NoError(t, err)
	assert.Contains(t, names, "lucky", "the owner reads the instances its identity stores")
}

// TestRestart covers F8: a restart of the shard changes neither the validity
// nor the members of an identity, and nothing rotates.
//
//nolint:paralleltest // sets an environment variable, see newRestartable.
func TestRestart(t *testing.T) {
	framework.Suite(t, framework.SerialSuite)

	server := newRestartable(t)
	c := server.start(gateOn)
	owner := c.newWorkspace(t)
	joiner := c.newWorkspace(t)
	consumer, consumerWS := c.newWorkspaceOn(t)

	c.installSchema(t, owner)
	c.installSchema(t, joiner)
	c.createExport(t, owner, "cowboys", nil)
	hash := c.export(t, owner, "cowboys", identityValid).Status.IdentityHash
	c.createExport(t, joiner, "cowboys", func(export *apisv1alpha2.APIExport) {
		export.Spec.Identity = &apisv1alpha2.Identity{}
		export.Spec.Identity.Hash = hash
	})
	c.createExport(t, joiner, "outsider", func(export *apisv1alpha2.APIExport) {
		export.Spec.Identity = &apisv1alpha2.Identity{}
		export.Spec.Identity.Hash = hash
	})
	joinerRef := c.reference(t, joiner, "cowboys")
	c.update(t, owner, "cowboys", func(export *apisv1alpha2.APIExport) {
		export.Spec.Identity.Members = []identityv1alpha1.HolderReference{joinerRef}
	})
	c.bind(t, consumer, joiner, "cowboys")
	uid := c.createCowboy(t, consumer, "luke")

	settled := func(export *apisv1alpha2.APIExport) (bool, string) {
		if ok, reason := hasEvents(2)(export); !ok {
			return false, reason
		}
		return export.Status.Identity.SuccessorKeyDigest != "", "the spare key is not published yet"
	}
	ownerBefore := c.export(t, owner, "cowboys", settled)
	joinerBefore := c.export(t, joiner, "cowboys", settled)
	c.export(t, joiner, "outsider", hasReason(apisv1alpha2.APIExportIdentityValid, identityv1alpha1.NotMemberReason))

	t.Log("Restarting the shard")
	c = server.start(gateOn)

	t.Log("F8: validity and members are unchanged")
	ownerAfter := c.export(t, owner, "cowboys", identityValid)
	joinerAfter := c.export(t, joiner, "cowboys", identityValid)
	assert.Equal(t, hash, ownerAfter.Status.IdentityHash)
	assert.Equal(t, hash, joinerAfter.Status.IdentityHash)
	assert.Equal(t, stateOf(t, ownerBefore).Members, stateOf(t, ownerAfter).Members)

	c.never(t, owner, "cowboys", func(export *apisv1alpha2.APIExport) bool {
		return !assert.ObjectsAreEqual(ownerBefore.Status.Identity, export.Status.Identity) ||
			!conditions.IsTrue(export, apisv1alpha2.APIExportIdentityValid)
	}, "the log of the owner does not change with a restart")
	c.never(t, joiner, "cowboys", func(export *apisv1alpha2.APIExport) bool {
		return !assert.ObjectsAreEqual(joinerBefore.Status.Identity, export.Status.Identity) ||
			!conditions.IsTrue(export, apisv1alpha2.APIExportIdentityValid)
	}, "the log of the member does not change with a restart")
	c.export(t, joiner, "outsider", hasReason(apisv1alpha2.APIExportIdentityValid, identityv1alpha1.NotMemberReason))

	t.Log("F8: the member is served, the outsider is not")
	c.requireCowboy(t, consumer, "luke", uid)
	require.EventuallyWithT(t, func(collect *assert.CollectT) {
		names, err := cowboysThrough(t, c.virtualWorkspace(t, joiner, "cowboys", consumerWS))
		require.NoError(collect, err)
		assert.Contains(collect, names, "luke")
	}, wait.ForeverTestTimeout, pollInterval)
	_, err := cowboysThrough(t, c.virtualWorkspace(t, joiner, "outsider", consumerWS))
	require.Error(t, err)
}
