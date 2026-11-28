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
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	kcptesting "github.com/kcp-dev/sdk/testing"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// TestNativeIdentity covers F1 and F3: a new APIExport gets a native identity
// that is served, and a rotation keeps the hash and deletes the used key.
func TestNativeIdentity(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	c := newClients(t, kcptesting.SharedKcpServer(t))
	provider := c.newWorkspace(t)
	consumer := c.newWorkspace(t)

	c.installSchema(t, provider)
	c.createExport(t, provider, "cowboys", nil)
	export := c.export(t, provider, "cowboys", identityValid)

	t.Log("F1: the hash is the digest of the inception event")
	log := logOf(export)
	require.Len(t, log.Events, 1)
	digest, err := identity.Digest(log.Events[0])
	require.NoError(t, err)
	hash := export.Status.IdentityHash
	assert.Equal(t, digest, hash)

	state := stateOf(t, export)
	assert.Equal(t, identity.KindNative, state.Kind)
	assert.Equal(t, identityv1alpha1.LogStatusNative, export.Status.Identity.LogStatus)
	assert.Equal(t, []identity.HolderReference{identity.ReferenceFromAPI(c.reference(t, provider, "cowboys"))}, state.Members,
		"the inception event names the creating APIExport")
	assert.True(t, conditions.IsTrue(export, identityv1alpha1.LogVerified))

	secret := c.secret(t, provider, "cowboys")
	assert.NotContains(t, secret.Data, "key", "a native identity has no legacy key")
	used := identity.SecretKeyPrefix + state.NextKeyDigests[0]
	assert.Contains(t, secret.Data, used, "the next key is in the secret")

	t.Log("F1: the export is served")
	c.bind(t, consumer, provider, "cowboys")
	uid := c.createCowboy(t, consumer, "luke")

	t.Log("F3: a requested rotation keeps the hash and rotates once")
	c.requestRotation(t, provider, "cowboys")
	rotated := c.export(t, provider, "cowboys", hasEvents(2))
	assert.Equal(t, hash, rotated.Status.IdentityHash)
	rotatedState := stateOf(t, rotated)
	assert.Equal(t, int64(1), rotatedState.Sequence)
	assert.NotContains(t, rotatedState.NextKeyDigests, state.NextKeyDigests[0])

	c.never(t, provider, "cowboys", func(export *apisv1alpha2.APIExport) bool {
		return len(logOf(export).Events) != 2
	}, "one request rotates once")

	t.Log("F3: the key that signed the event is gone from the secret")
	require.Eventually(t, func() bool {
		_, held := c.secret(t, provider, "cowboys").Data[used]
		return !held
	}, settleTime*4, pollInterval)

	t.Log("F3: the instances stay served")
	c.requireCowboy(t, consumer, "luke", uid)
	binding, err := c.kcp.Cluster(consumer).ApisV1alpha2().APIBindings().Get(t.Context(), "cowboys", metav1.GetOptions{})
	require.NoError(t, err)
	require.Len(t, binding.Status.BoundResources, 1)
	assert.Equal(t, hash, binding.Status.BoundResources[0].Schema.IdentityHash)
}

// TestKeyMovedOut covers F22: a next key the owner moved out of the secret
// is not generated again, and the rotation succeeds once it is back.
func TestKeyMovedOut(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	c := newClients(t, kcptesting.SharedKcpServer(t))
	provider := c.newWorkspace(t)

	c.installSchema(t, provider)
	c.createExport(t, provider, "cowboys", nil)
	export := c.export(t, provider, "cowboys", func(export *apisv1alpha2.APIExport) (bool, string) {
		if ok, reason := identityValid(export); !ok {
			return false, reason
		}
		return export.Status.Identity.SuccessorKeyDigest != "", "the spare key is not published yet"
	})
	next := identity.SecretKeyPrefix + stateOf(t, export).NextKeyDigests[0]

	t.Log("Moving the next key out of the secret")
	secrets := c.kube.Cluster(provider).CoreV1().Secrets(secretNamespace)
	secret := c.secret(t, provider, "cowboys")
	moved := secret.Data[next]
	require.NotEmpty(t, moved)
	delete(secret.Data, next)
	_, err := secrets.Update(t.Context(), secret, metav1.UpdateOptions{})
	require.NoError(t, err)
	entries := len(keyEntries(secret))

	t.Log("Requesting a rotation")
	c.requestRotation(t, provider, "cowboys")
	c.export(t, provider, "cowboys", hasReason(identityv1alpha1.KeyAvailable, identityv1alpha1.KeyMissingReason))
	c.never(t, provider, "cowboys", func(export *apisv1alpha2.APIExport) bool {
		return len(logOf(export).Events) != 1 || !conditions.IsTrue(export, apisv1alpha2.APIExportIdentityValid)
	}, "no rotation while the key is missing, and the export keeps serving")
	assert.Len(t, keyEntries(c.secret(t, provider, "cowboys")), entries, "no key is generated in place of the missing one")

	t.Log("Putting the key back")
	secret = c.secret(t, provider, "cowboys")
	secret.Data[next] = moved
	_, err = secrets.Update(t.Context(), secret, metav1.UpdateOptions{})
	require.NoError(t, err)

	rotated := c.export(t, provider, "cowboys", hasEvents(2))
	assert.Equal(t, export.Status.IdentityHash, rotated.Status.IdentityHash)
	assert.True(t, conditions.IsTrue(rotated, identityv1alpha1.KeyAvailable))
}

// TestThirtyRotations covers F4: after 30 rotations the log verifies, a consumer
// on another shard binds the identity, and the size of the status is recorded.
func TestThirtyRotations(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	const rotations = 30

	c := newClients(t, kcptesting.SharedKcpServer(t))
	provider := c.newWorkspace(t, kcptesting.WithRootShard())
	consumerOptions := []kcptesting.UnprivilegedWorkspaceOption{}
	for _, shard := range c.server.ShardNames() {
		if shard != corev1alpha1.RootShard {
			consumerOptions = append(consumerOptions, kcptesting.WithShard(shard))
			break
		}
	}
	consumer := c.newWorkspace(t, consumerOptions...)

	c.installSchema(t, provider)
	c.createExport(t, provider, "cowboys", nil)
	export := c.export(t, provider, "cowboys", identityValid)
	hash := export.Status.IdentityHash

	for rotation := 1; rotation <= rotations; rotation++ {
		c.requestRotation(t, provider, "cowboys")
		c.export(t, provider, "cowboys", hasEvents(rotation+1))
	}

	export = c.export(t, provider, "cowboys", hasEvents(rotations+1))
	assert.Equal(t, hash, export.Status.IdentityHash, "the hash stays fixed through every rotation")
	state := stateOf(t, export)
	assert.Equal(t, int64(rotations), state.Sequence)

	status, err := json.Marshal(export.Status.Identity)
	require.NoError(t, err)
	object, err := json.Marshal(export)
	require.NoError(t, err)
	t.Logf("F4: status.identity after %d rotations with 1 member: %d bytes of JSON, the whole APIExport: %d bytes", rotations, len(status), len(object))

	t.Log("A consumer on another shard binds the identity")
	c.bind(t, consumer, provider, "cowboys")
	c.createCowboy(t, consumer, "luke")

	secret := c.secret(t, provider, "cowboys")
	assert.LessOrEqual(t, len(keyEntries(secret)), 3, "used keys do not pile up in the secret")
}
