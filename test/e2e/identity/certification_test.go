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
	"context"
	"crypto/ed25519"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	"github.com/kcp-dev/sdk/apis/core"
	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	kcpclientset "github.com/kcp-dev/sdk/client/clientset/versioned/cluster"
	"github.com/kcp-dev/sdk/identity"
	kcptesting "github.com/kcp-dev/sdk/testing"
	kcptestinghelpers "github.com/kcp-dev/sdk/testing/helpers"
	kcptestingserver "github.com/kcp-dev/sdk/testing/server"

	cacheclient "github.com/kcp-dev/kcp/pkg/cache/client"
	"github.com/kcp-dev/kcp/pkg/cache/client/shard"
	"github.com/kcp-dev/kcp/pkg/identity/holders"
	"github.com/kcp-dev/kcp/test/e2e/framework"
	cache2e "github.com/kcp-dev/kcp/test/e2e/reconciler/cache"
)

const (
	// ghostShard is the name of a shard that does not exist.
	// No shard reconciles what the cache server holds under it, so an object written there stays as written.
	ghostShard = "ghost"
	// ghostCluster is the name of a logical cluster that does not exist.
	ghostCluster = "ghost-cluster"
)

// cacheWriter writes into the cache server of a sharded server, as someone with write access to it would.
type cacheWriter struct {
	kcp kcpclientset.ClusterInterface
}

// newCacheWriter returns a writer for the cache server sharded-test-server started for the server.
func newCacheWriter(t *testing.T, server kcptestingserver.RunningServer) cacheWriter {
	t.Helper()

	kubeconfigPath := filepath.Join(filepath.Dir(server.KubeconfigPath()), "..", ".kcp-cache", "cache.kubeconfig")
	kubeconfig, err := kcptestinghelpers.LoadKubeConfig(kubeconfigPath, "cache")
	require.NoError(t, err)
	cfg, err := kubeconfig.ClientConfig()
	require.NoError(t, err)
	kcp, err := kcpclientset.NewForConfig(cache2e.ClientRoundTrippersFor(cfg))
	require.NoError(t, err)
	return cacheWriter{kcp: kcp}
}

// ghostContext addresses the shard that does not exist.
func ghostContext(ctx context.Context) context.Context {
	return cacheclient.WithShardInContext(ctx, shard.New(ghostShard))
}

// writeExport writes an APIExport into the cache server, in the logical cluster given, under the shard that does not exist.
// It replaces one written there before. No shard has the export; every shard sees it.
func (writer cacheWriter) writeExport(t *testing.T, cluster logicalcluster.Name, export *apisv1alpha2.APIExport) {
	t.Helper()

	exports := writer.kcp.Cluster(cluster.Path()).ApisV1alpha2().APIExports()
	err := exports.Delete(ghostContext(t.Context()), export.Name, metav1.DeleteOptions{})
	require.True(t, err == nil || apierrors.IsNotFound(err), "deleting the ghost APIExport: %v", err)
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		_, err := exports.Create(ghostContext(t.Context()), export, metav1.CreateOptions{})
		if err != nil {
			return false, err.Error()
		}
		return true, ""
	}, 30*time.Second, 100*time.Millisecond, "writing the ghost APIExport")
	t.Cleanup(func() {
		//nolint:usetesting // the context of the test is done when its cleanups run
		_ = exports.Delete(ghostContext(context.Background()), export.Name, metav1.DeleteOptions{})
	})
}

// writeGhostExport writes an APIExport with the status into a logical cluster that does not exist.
func (writer cacheWriter) writeGhostExport(t *testing.T, name string, status apisv1alpha2.APIExportStatus) {
	t.Helper()

	writer.writeExport(t, ghostCluster, &apisv1alpha2.APIExport{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status:     status,
	})
}

// ghostReference is the location of a ghost APIExport.
func ghostReference(name string) identity.HolderReference {
	return holders.APIExportReference(ghostCluster, name)
}

// certification signs that the anchor is the first master key of the legacy identity.
func (platform platformKey) certification(identityHash string, anchor ed25519.PublicKey) identityv1alpha1.Certification {
	platform.t.Helper()

	certification, err := identity.SignCertification(platform.key, identityHash, anchor)
	require.NoError(platform.t, err)
	return identity.CertificationToAPI(certification)
}

// anchorVerified returns a check that the APIExport may serve and reports the anchor of its identity as verified or not.
func anchorVerified(verified bool) func(*apisv1alpha2.APIExport) (bool, string) {
	return func(export *apisv1alpha2.APIExport) (bool, string) {
		if ok, reason := identityValid(export); !ok {
			return false, reason
		}
		condition := conditions.Get(export, identityv1alpha1.IdentityAnchorVerified)
		if condition == nil {
			return false, "no IdentityAnchorVerified condition"
		}
		return (condition.Status == corev1.ConditionTrue) == verified, "IdentityAnchorVerified is " + string(condition.Status)
	}
}

// F15, R8, S12, S15: the anchor of an identity that predates signed identities is only as good as the cache server
// until a platform key certifies it. Afterwards a holder with another anchor changes nothing.
//
//nolint:paralleltest // the serial suite runs one sharded server at a time
func TestCertification(t *testing.T) {
	framework.Suite(t, framework.SerialSuite)

	platform, attacker := newPlatformKey(t), newPlatformKey(t)
	server := framework.PrivateShardedKcpServer(t, 2,
		"--shard-identity-platform-keys-file="+writePlatformKeys(t, platform),
	)
	cfg := server.BaseConfig(t)
	c := newClients(t, cfg)
	cache := newCacheWriter(t, server)

	orgPath, _ := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path(), kcptesting.WithType(core.RootCluster.Path(), "organization"), kcptesting.WithShard(corev1alpha1.RootShard))
	ownerPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath, kcptesting.WithShard(corev1alpha1.RootShard))
	secondPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath, kcptesting.WithShard(secondShard))
	consumerPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath, kcptesting.WithShard(secondShard))
	group := framework.UniqueGroup(".certified.identity.dev")
	holderPaths := []logicalcluster.Path{ownerPath, secondPath}

	t.Log("An identity with a legacy key, held on both shards through copies of the secret")
	_, err := c.kube.Cluster(ownerPath).CoreV1().Namespaces().Create(t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: secretNamespace}}, metav1.CreateOptions{})
	require.NoError(t, err)
	_, err = c.kube.Cluster(ownerPath).CoreV1().Secrets(secretNamespace).Create(t.Context(), &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: group},
		StringData: map[string]string{apisv1alpha1.SecretKeyAPIExportIdentity: "a-legacy-key-to-certify"},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	c.createSheriffsExport(t, ownerPath, group, &apisv1alpha2.Identity{SecretRef: secretRef(group)})
	c.copySecret(t, ownerPath, secondPath, group)
	c.createExport(t, secondPath, group, &apisv1alpha2.Identity{SecretRef: secretRef(group)})
	legacy := c.eventuallyExport(t, ownerPath, group, anchorVerified(false))
	c.eventuallyExport(t, secondPath, group, anchorVerified(false))
	identityHash := legacy.Status.IdentityHash
	anchor := ed25519.PublicKey(legacy.Status.Identity.Anchor)
	require.NotEqual(t, identity.NativeHash(anchor), identityHash, "the hash of a legacy identity does not prove its anchor")

	c.bind(t, ownerPath, group, consumerPath)
	c.eventuallyBinding(t, consumerPath, group, bound)
	createSheriff(t, cfg, consumerPath, group, "before-the-ghost")

	// S12
	t.Log("A certification signed with a key that is no platform key is refused")
	attackerAnchor := identity.PublicKey(attacker.key)
	c.patchExport(t, secondPath, group, identityPatch(t, map[string]any{
		"certification": attacker.certification(identityHash, attackerAnchor),
	}))
	refused := c.eventuallyExport(t, secondPath, group, intentRejected("spec.identity.certification: not signed by a platform key"))
	assert.Nil(t, refused.Status.Identity.Certification)
	c.patchExport(t, secondPath, group, identityPatch(t, map[string]any{"certification": nil}))

	// R8
	t.Log("Someone with write access to the cache server adds a holder with an anchor of their own: nobody can tell which anchor is true")
	ghostProof, err := identity.SignPossession(attacker.key, identityHash, ghostReference(group))
	require.NoError(t, err)
	ghostStatus := apisv1alpha2.APIExportStatus{
		IdentityHash: identityHash,
		Identity: &identityv1alpha1.HolderStatus{
			Anchor:          attackerAnchor,
			PossessionProof: new(identity.PossessionProofToAPI(ghostProof)),
		},
	}
	cache.writeGhostExport(t, group, ghostStatus)
	for _, path := range holderPaths {
		c.eventuallyExport(t, path, group, identityIs(corev1.ConditionFalse, identityv1alpha1.IdentityAnchorConflictReason))
	}
	c.eventuallyBinding(t, consumerPath, group, notServed)

	// F15
	t.Log("The instance admin certifies the anchor with the CLI: the identity is valid and verified on both shards")
	newCLI(t, server).mustRun(ownerPath, "certify", "apiexport", group, "--platform-key", writePrivateKey(t, platform.key))
	for _, path := range holderPaths {
		certified := c.eventuallyExport(t, path, group, anchorVerified(true))
		assert.Equal(t, identityHash, certified.Status.IdentityHash)
		require.NotNil(t, certified.Status.Identity.Certification, "every holder stores the certification")
		assert.Equal(t, []byte(anchor), certified.Status.Identity.Certification.Anchor, "the CLI derives the anchor from the secret")
	}
	c.eventuallyBinding(t, consumerPath, group, bound)
	requireSheriff(t, cfg, consumerPath, group, "before-the-ghost")

	// S15
	t.Log("The holder with the other anchor changes nothing any more, whatever it claims")
	ghostStatus.Conditions = append(ghostStatus.Conditions, *conditions.TrueCondition(apisv1alpha2.APIExportIdentityValid))
	ghostStatus.Identity.Certification = new(attacker.certification(identityHash, attackerAnchor))
	cache.writeGhostExport(t, group, ghostStatus)
	c.bind(t, ownerPath, group, ownerPath)
	c.eventuallyBinding(t, ownerPath, group, bound)
	require.Never(t, func() bool {
		for _, path := range holderPaths {
			export, err := c.getExport(t.Context(), path, group)
			if err != nil || !conditions.IsTrue(export, identityv1alpha1.IdentityValid) || !conditions.IsTrue(export, identityv1alpha1.IdentityAnchorVerified) {
				return true
			}
		}
		return false
	}, 5*time.Second, 200*time.Millisecond, "a certified identity must stay valid")
	names, err := virtualWorkspaceSheriffs(t.Context(), cfg, ghostCluster, group, group)
	assert.Error(t, err, "the ghost holder gets at nothing through a virtual workspace, got %s", joinNames(names))
}
