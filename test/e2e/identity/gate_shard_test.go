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
	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	kcptesting "github.com/kcp-dev/sdk/testing"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// gateOffShard is the shard that runs without the IdentityStatements gate.
const gateOffShard = "shard-1"

// legacyRootIdentities gives every APIExport of the root workspace an identity with a legacy key.
const legacyRootIdentities = `identities:
- export: cache.kcp.io
  identity: legacy-root-identity-of-cache
- export: migration.kcp.io
  identity: legacy-root-identity-of-migration
- export: shards.core.kcp.io
  identity: legacy-root-identity-of-shards
- export: tenancy.kcp.io
  identity: legacy-root-identity-of-tenancy
- export: topology.kcp.io
  identity: legacy-root-identity-of-topology
`

// F16: on a shard with the gate off an identity with a legacy key is served as before,
// and an identity that only signatures vouch for is not served at all.
//
//nolint:paralleltest // the serial suite runs one sharded server at a time
func TestIdentityStatementsGateOffOnOneShard(t *testing.T) {
	framework.Suite(t, framework.SerialSuite)

	// The identities of the core exports must be legacy ones, as in an installation that is older than the gate:
	// with native identities a shard with the gate off could not serve the core APIs and would not start.
	rootIdentities := filepath.Join(t.TempDir(), "root-identities.yaml")
	require.NoError(t, os.WriteFile(rootIdentities, []byte(legacyRootIdentities), 0o600))

	server := framework.PrivateShardedKcpServer(t, 2,
		"--shard-root-identities-file="+rootIdentities,
		"--feature-gates-for-shard=1=IdentityStatements=false",
	)
	cfg := server.BaseConfig(t)
	c := newClients(t, cfg)

	onRoot := kcptesting.WithShard(corev1alpha1.RootShard)
	onGateOff := kcptesting.WithShard(gateOffShard)

	orgPath, _ := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path(), kcptesting.WithType(core.RootCluster.Path(), "organization"), onRoot)
	legacyPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath, onRoot)
	nativePath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath, onRoot)
	gateOffProviderPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath, onGateOff)
	gateOffConsumerPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath, onGateOff)
	gateOnConsumerPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath, onRoot)

	legacyGroup := framework.UniqueGroup(".legacy.identity.dev")
	nativeGroup := framework.UniqueGroup(".native.identity.dev")
	gateOffGroup := framework.UniqueGroup(".gateoff.identity.dev")

	t.Log("On the shard with the gate on: an export with a legacy key and an export with a native identity")
	_, err := c.kube.Cluster(legacyPath).CoreV1().Namespaces().Create(t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: secretNamespace}}, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = c.kube.Cluster(legacyPath).CoreV1().Secrets(secretNamespace).Create(t.Context(), &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: legacyGroup},
		StringData: map[string]string{apisv1alpha1.SecretKeyAPIExportIdentity: "a-legacy-key-of-the-test"},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	c.createSheriffsExport(t, legacyPath, legacyGroup, &apisv1alpha2.Identity{SecretRef: secretRef(legacyGroup)})
	legacy := c.eventuallyExport(t, legacyPath, legacyGroup, identityValid)
	require.NotNil(t, legacy.Status.Identity, "the shard with the gate on signs for the legacy identity")
	require.NotEqual(t, identity.NativeHash(legacy.Status.Identity.Anchor), legacy.Status.IdentityHash)

	c.createSheriffsExport(t, nativePath, nativeGroup, nil)
	native := c.eventuallyExport(t, nativePath, nativeGroup, identityValid)
	require.Equal(t, identity.NativeHash(native.Status.Identity.Anchor), native.Status.IdentityHash)

	t.Log("On the shard with the gate off: the legacy identity is served as before")
	c.bind(t, legacyPath, legacyGroup, gateOffConsumerPath)
	c.eventuallyBinding(t, gateOffConsumerPath, legacyGroup, bound)
	createSheriff(t, cfg, gateOffConsumerPath, legacyGroup, "of-legacy")

	t.Log("On the shard with the gate off: the native identity is not served")
	c.bind(t, nativePath, nativeGroup, gateOffConsumerPath)
	refused := c.eventuallyBinding(t, gateOffConsumerPath, nativeGroup, notServed)
	assert.Empty(t, refused.Status.BoundResources)
	assert.Contains(t, refusedMessage(refused), "IdentityStatements feature gate")

	t.Log("On the shard with the gate on: the native identity is served")
	c.bind(t, nativePath, nativeGroup, gateOnConsumerPath)
	c.eventuallyBinding(t, gateOnConsumerPath, nativeGroup, bound)
	createSheriff(t, cfg, gateOnConsumerPath, nativeGroup, "of-native")

	t.Log("An export created on the shard with the gate off gets an identity as before")
	c.createSheriffsExport(t, gateOffProviderPath, gateOffGroup, nil)
	gateOff := c.eventuallyExport(t, gateOffProviderPath, gateOffGroup, identityValid)
	assert.Nil(t, gateOff.Status.Identity, "nothing is signed with the gate off")
	secret, err := c.kube.Cluster(gateOffProviderPath).CoreV1().Secrets(secretNamespace).Get(t.Context(), gateOffGroup, metav1.GetOptions{})
	require.NoError(t, err)
	assert.Contains(t, secret.Data, apisv1alpha1.SecretKeyAPIExportIdentity)
	assert.NotContains(t, secret.Data, identity.SecretKeyMaster)

	t.Log("It is served on its own shard")
	c.bind(t, gateOffProviderPath, gateOffGroup, gateOffConsumerPath)
	c.eventuallyBinding(t, gateOffConsumerPath, gateOffGroup, bound)

	t.Log("A shard with the gate on does not serve it: its shard publishes nothing that proves who holds the identity")
	c.bind(t, gateOffProviderPath, gateOffGroup, gateOnConsumerPath)
	c.eventuallyBinding(t, gateOnConsumerPath, gateOffGroup, notServed)
}

// refusedMessage returns the message of the condition a binding refuses its export with.
func refusedMessage(binding *apisv1alpha2.APIBinding) string {
	for _, condition := range binding.Status.Conditions {
		if condition.Type == apisv1alpha2.APIExportValid && condition.Reason == identityv1alpha1.IdentityNotServedReason {
			return condition.Message
		}
	}
	return ""
}
