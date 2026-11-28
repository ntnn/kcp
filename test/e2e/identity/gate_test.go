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
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	"github.com/kcp-dev/sdk/apis/core"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	kcptesting "github.com/kcp-dev/sdk/testing"
	kcptestingserver "github.com/kcp-dev/sdk/testing/server"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/test/e2e/framework"
)

const (
	gateOn  = "--feature-gates=KeyEventIdentities=true"
	gateOff = "--feature-gates=KeyEventIdentities=false"
)

// legacyHashOf returns the hash of the legacy key in the secret: the identity as it is without the gate.
func legacyHashOf(t *testing.T, secret *corev1.Secret) string {
	t.Helper()
	key := secret.Data[apisv1alpha1.SecretKeyAPIExportIdentity]
	require.NotEmpty(t, key, "the secret must hold a legacy key")
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:])
}

// TestGateOff covers F5: without the gate an identity is what it is today,
// the hash of the key in its secret, and no log is written.
func TestGateOff(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.SerialSuite)

	c := newClients(t, kcptesting.PrivateKcpServer(t, kcptestingserver.WithCustomArguments(gateOff)))
	provider := c.newWorkspace(t)
	consumer := c.newWorkspace(t)

	c.installSchema(t, provider)
	c.createExport(t, provider, "cowboys", nil)
	export := c.export(t, provider, "cowboys", identityValid)

	assert.Equal(t, legacyHashOf(t, c.secret(t, provider, "cowboys")), export.Status.IdentityHash)
	assert.Nil(t, export.Status.Identity, "no log in the status")
	assert.Empty(t, keyEntries(c.secret(t, provider, "cowboys")), "no key of a log in the secret")

	c.bind(t, consumer, provider, "cowboys")
	c.createCowboy(t, consumer, "luke")

	c.never(t, provider, "cowboys", func(export *apisv1alpha2.APIExport) bool {
		return export.Status.Identity != nil
	}, "no log is written without the gate")
}

// TestGateTurnedOff covers the second half of F20 and of F5: on a shard that runs without
// the gate a legacy identity is served as today and its log is left untouched, and a
// native identity, which has no legacy key, is not valid.
//
//nolint:paralleltest // sets an environment variable, see newRestartable.
func TestGateTurnedOff(t *testing.T) {
	framework.Suite(t, framework.SerialSuite)

	server := newRestartable(t)
	c := server.start(gateOn)
	provider := c.newWorkspace(t)

	t.Log("Creating a native identity and a legacy identity with the gate on")
	c.installSchema(t, provider)
	c.createExport(t, provider, "native", nil)
	_, err := c.kube.Cluster(provider).CoreV1().Secrets("default").Create(t.Context(), &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "legacy"},
		StringData: map[string]string{apisv1alpha1.SecretKeyAPIExportIdentity: "a legacy key"},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	c.createExport(t, provider, "legacy", func(export *apisv1alpha2.APIExport) {
		export.Spec.Identity = &apisv1alpha2.Identity{
			SecretRef: &corev1.SecretReference{
				Namespace: "default",
				Name:      "legacy",
			},
		}
	})

	native := c.export(t, provider, "native", identityValid)
	require.Equal(t, identity.KindNative, stateOf(t, native).Kind)
	legacy := c.export(t, provider, "legacy", func(export *apisv1alpha2.APIExport) (bool, string) {
		if ok, reason := identityValid(export); !ok {
			return false, reason
		}
		return export.Status.Identity != nil && export.Status.Identity.SuccessorKeyDigest != "", "the log is not settled yet"
	})
	require.Equal(t, identity.KindUnverified, stateOf(t, legacy).Kind)
	assert.Equal(t, identityv1alpha1.LogUncertifiedReason, conditions.GetReason(legacy, identityv1alpha1.LogVerified),
		"a legacy identity carries a condition saying its log is unverified")

	t.Log("Restarting the shard without the gate")
	c = server.start(gateOff)

	t.Log("The legacy identity is served as today and its status is left untouched")
	after := c.export(t, provider, "legacy", identityValid)
	assert.Equal(t, legacy.Status.IdentityHash, after.Status.IdentityHash)
	c.never(t, provider, "legacy", func(export *apisv1alpha2.APIExport) bool {
		return !assert.ObjectsAreEqual(legacy.Status.Identity, export.Status.Identity) ||
			!conditions.IsTrue(export, apisv1alpha2.APIExportIdentityValid)
	}, "the log of a legacy identity is left untouched without the gate")

	t.Log("The native identity has no legacy key and is not valid")
	c.export(t, provider, "native", hasReason(apisv1alpha2.APIExportIdentityValid, apisv1alpha2.IdentityVerificationFailedReason))
}

// TestGateOffOnOneShard covers the first half of F20: a legacy identity on a shard
// without the gate is served there as today and its status is untouched, and a
// consumer on a shard with the gate binds it.
//
//nolint:paralleltest // starts a sharded-test-server on fixed ports, see framework.PrivateShardedKcpServer.
func TestGateOffOnOneShard(t *testing.T) {
	framework.Suite(t, framework.SerialSuite)

	c := newClients(t, framework.PrivateShardedKcpServer(t, 2, "--shard1-feature-gates=KeyEventIdentities=false"))
	provider := c.newWorkspace(t, kcptesting.WithShard("shard-1"))
	consumer := c.newWorkspace(t, kcptesting.WithRootShard())
	native := c.newWorkspace(t, kcptesting.WithRootShard())

	c.installSchema(t, provider)
	c.createExport(t, provider, "cowboys", nil)
	export := c.export(t, provider, "cowboys", identityValid)
	assert.Equal(t, legacyHashOf(t, c.secret(t, provider, "cowboys")), export.Status.IdentityHash,
		"an identity created on the shard without the gate is a legacy identity")
	assert.Nil(t, export.Status.Identity)

	t.Log("A consumer on the shard with the gate binds the identity that has no log")
	c.bind(t, consumer, provider, "cowboys")
	uid := c.createCowboy(t, consumer, "luke")

	t.Log("An identity created on the shard with the gate is native")
	c.installSchema(t, native)
	c.createExport(t, native, "cowboys", nil)
	nativeExport := c.export(t, native, "cowboys", identityValid)
	assert.Equal(t, identity.KindNative, stateOf(t, nativeExport).Kind)

	c.never(t, provider, "cowboys", func(export *apisv1alpha2.APIExport) bool {
		return export.Status.Identity != nil
	}, "the status of the identity on the shard without the gate is left untouched")
	c.requireCowboy(t, consumer, "luke", uid)
}

// TestRootIdentitiesFile checks that a shard that bootstraps the identities of the
// core APIExports from a file becomes ready with the gate on. The file writes legacy
// keys, so the core identities are legacy identities with their hash unchanged.
func TestRootIdentitiesFile(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.SerialSuite)

	const key = "a key from the root identities file"
	file := filepath.Join(t.TempDir(), "root-identities.yaml")
	require.NoError(t, os.WriteFile(file, []byte("identities:\n- export: tenancy.kcp.io\n  identity: "+key+"\n"), 0o600))

	// PrivateKcpServer returns once the server reports ready.
	c := newClients(t, kcptesting.PrivateKcpServer(t, kcptestingserver.WithCustomArguments(gateOn, "--root-identities-file="+file)))

	export := c.export(t, core.RootCluster.Path(), "tenancy.kcp.io", identityValid)
	sum := sha256.Sum256([]byte(key))
	assert.Equal(t, hex.EncodeToString(sum[:]), export.Status.IdentityHash, "the hash is the hash of the key in the file")
	state := stateOf(t, export)
	assert.Equal(t, identity.KindUnverified, state.Kind)
	assert.Empty(t, state.Members, "a legacy identity names no member, it is served by the shared member key")

	other := c.export(t, core.RootCluster.Path(), "topology.kcp.io", identityValid)
	assert.Equal(t, identity.KindNative, stateOf(t, other).Kind, "an identity the file does not name is native")

	t.Log("Workspaces are served")
	c.newWorkspace(t)
}
