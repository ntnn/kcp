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
	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	"github.com/kcp-dev/sdk/apis/core"
	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	kcptesting "github.com/kcp-dev/sdk/testing"

	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// cacheDelay is how long the cache server of the test holds every request back.
// A shard learns that much later what a holder on another shard stored.
const cacheDelay = "3s"

// R4, R5: the shards of an instance learn from each other through the cache server, with a delay.
// Two holders of one legacy secret that replace the master key within that delay fork the identity;
// a holder that was removed is served on another shard until the statement arrives there.
//
//nolint:paralleltest // the serial suite runs one sharded server at a time
func TestSlowCacheServer(t *testing.T) {
	framework.Suite(t, framework.SerialSuite)

	platform := newPlatformKey(t)
	server := framework.PrivateShardedKcpServer(t, 2,
		"--shard-identity-platform-keys-file="+writePlatformKeys(t, platform),
		"--cache-synthetic-delay="+cacheDelay,
	)
	cfg := server.BaseConfig(t)
	c := newClients(t, cfg)
	plugin := newCLI(t, server)

	onRoot, onSecond := kcptesting.WithShard(corev1alpha1.RootShard), kcptesting.WithShard(secondShard)
	orgPath, _ := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path(), kcptesting.WithType(core.RootCluster.Path(), "organization"), onRoot)

	t.Run("R5: a removed holder is served until the statement arrives", func(t *testing.T) {
		ownerPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath, onRoot)
		namedPath, namedWorkspace := kcptesting.NewWorkspaceFixture(t, server, orgPath, onSecond)
		group := framework.UniqueGroup(".slow.identity.dev")

		c.createSheriffsExport(t, ownerPath, group, nil)
		identityHash := c.eventuallyExport(t, ownerPath, group, identityValid).Status.IdentityHash
		c.createSheriffsExport(t, namedPath, group, &apisv1alpha2.Identity{
			HolderSpec: identityv1alpha1.HolderSpec{Hash: identityHash},
		})
		c.patchExport(t, ownerPath, group, membersPatch(t, exportReference(logicalcluster.Name(namedWorkspace.Spec.Cluster), group)))
		c.eventuallyExport(t, namedPath, group, identityValid)

		t.Log("The owner removes the named holder; its shard has not heard of it yet")
		c.patchExport(t, ownerPath, group, membersPatch(t, exportReference(logicalcluster.Name("nobody"), group)))
		c.eventuallyExport(t, ownerPath, group, func(export *apisv1alpha2.APIExport) (bool, string) {
			return export.Status.Identity.Current != nil && export.Status.Identity.Current.Generation == 2, "the owner did not sign the removal yet"
		})
		stale, err := c.getExport(t.Context(), namedPath, group)
		require.NoError(t, err)
		assert.True(t, conditions.IsTrue(stale, identityv1alpha1.IdentityValid), "within the delay of the cache server the removed holder is still served on its shard")

		t.Log("The statement arrives: the removed holder is not served any more")
		c.eventuallyExport(t, namedPath, group, identityIs(corev1.ConditionFalse, identityv1alpha1.IdentityNotMemberReason))
	})

	t.Run("R4: two holders of one secret replace the master key at once", func(t *testing.T) {
		firstPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath, onRoot)
		secondPath, secondWorkspace := kcptesting.NewWorkspaceFixture(t, server, orgPath, onSecond)
		group := framework.UniqueGroup(".shared.identity.dev")
		holderPaths := []logicalcluster.Path{firstPath, secondPath}

		_, err := c.kube.Cluster(firstPath).CoreV1().Namespaces().Create(t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: secretNamespace}}, metav1.CreateOptions{})
		require.NoError(t, err)
		_, err = c.kube.Cluster(firstPath).CoreV1().Secrets(secretNamespace).Create(t.Context(), &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: group},
			StringData: map[string]string{apisv1alpha1.SecretKeyAPIExportIdentity: "a-legacy-key-two-workspaces-share"},
		}, metav1.CreateOptions{})
		require.NoError(t, err)
		c.copySecret(t, firstPath, secondPath, group)
		for _, path := range holderPaths {
			c.createSheriffsExport(t, path, group, &apisv1alpha2.Identity{SecretRef: secretRef(group)})
		}
		var identityHash string
		for _, path := range holderPaths {
			identityHash = c.eventuallyExport(t, path, group, identityValid).Status.IdentityHash
		}

		t.Log("Both holders are asked for a master key of their own before either hears of the other")
		for _, path := range holderPaths {
			c.patchExport(t, path, group, newMasterKeyPatch)
		}
		for _, path := range holderPaths {
			forked := c.eventuallyExport(t, path, group, identityIs(corev1.ConditionFalse, identityv1alpha1.IdentityForkReason))
			assert.Len(t, forked.Status.Identity.Evidence, 2, "both transitions are kept as evidence")
			assert.Equal(t, identityHash, forked.Status.IdentityHash)
		}

		t.Log("The first holder is asked for a new key, which was never a master key, and the instance admin recovers the identity to it")
		c.patchExport(t, firstPath, group, newMasterKeyPatch)
		c.eventuallyExport(t, firstPath, group, func(export *apisv1alpha2.APIExport) (bool, string) {
			return export.Status.Identity != nil && export.Status.Identity.KeyOffer != nil, "the holder offers no key yet"
		})
		plugin.mustRun(firstPath, "recover", "apiexport", group,
			"--platform-key", writePrivateKey(t, platform.key),
			"--offered-key",
			"--member", secondWorkspace.Spec.Cluster+"/"+group,
		)
		for _, path := range holderPaths {
			recovered := c.eventuallyExport(t, path, group, recoveredAt(1))
			assert.Equal(t, identityHash, recovered.Status.IdentityHash)
			assert.Empty(t, recovered.Status.Identity.Evidence)
		}
		first, err := c.getExport(t.Context(), firstPath, group)
		require.NoError(t, err)
		assert.NotNil(t, first.Status.Identity.PossessionProof, "the first holder has the master key of the recovered identity")
	})
}
