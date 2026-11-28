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
	"crypto/rand"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	tenancyv1alpha1 "github.com/kcp-dev/sdk/apis/tenancy/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	"github.com/kcp-dev/sdk/identity"
	kcptesting "github.com/kcp-dev/sdk/testing"

	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// legacyKey is the key of the legacy identity the tests share between APIExports.
const legacyKey = "a legacy key two exports share"

// legacy is a legacy identity two APIExports on different shards serve, each from
// its own secret with the same legacy key and each with a consumer.
type legacy struct {
	c          clients
	hash       string
	first      logicalcluster.Path
	second     logicalcluster.Path
	secondWS   *tenancyv1alpha1.Workspace
	consumers  [2]logicalcluster.Path
	consumerWS [2]*tenancyv1alpha1.Workspace
	// inception is the inception event every holder of the legacy key derives.
	inception identity.Event
}

// createLegacySecret creates the identity secret of an APIExport with a legacy key in it.
func (c clients) createLegacySecret(t *testing.T, path logicalcluster.Path, name, key string) {
	t.Helper()
	_, err := c.kube.Cluster(path).CoreV1().Secrets("default").Create(t.Context(), &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		StringData: map[string]string{apisv1alpha1.SecretKeyAPIExportIdentity: key},
	}, metav1.CreateOptions{})
	require.NoError(t, err)
}

// withLegacySecret makes an APIExport reference the secret createLegacySecret creates.
func withLegacySecret(export *apisv1alpha2.APIExport) {
	export.Spec.Identity = &apisv1alpha2.Identity{
		SecretRef: &corev1.SecretReference{
			Namespace: "default",
			Name:      export.Name,
		},
	}
}

// settledLegacy accepts an APIExport that serves a legacy identity with its log written.
func settledLegacy(export *apisv1alpha2.APIExport) (bool, string) {
	if ok, reason := identityValid(export); !ok {
		return false, reason
	}
	if export.Status.Identity == nil || export.Status.Identity.SharedMemberProof == nil {
		return false, "the shared member proof is not written yet"
	}
	return true, ""
}

// newLegacy creates the two APIExports with the legacy key and their consumers.
func newLegacy(t *testing.T, c clients) legacy {
	t.Helper()

	secondOptions := []kcptesting.UnprivilegedWorkspaceOption{}
	for _, shard := range c.server.ShardNames() {
		if shard != corev1alpha1.RootShard {
			secondOptions = append(secondOptions, kcptesting.WithShard(shard))
			break
		}
	}
	l := legacy{
		c:     c,
		first: c.newWorkspace(t, kcptesting.WithRootShard()),
	}
	l.second, l.secondWS = c.newWorkspaceOn(t, secondOptions...)
	for index := range l.consumers {
		l.consumers[index], l.consumerWS[index] = c.newWorkspaceOn(t)
	}

	for _, path := range []logicalcluster.Path{l.first, l.second} {
		c.installSchema(t, path)
		c.createLegacySecret(t, path, "cowboys", legacyKey)
		c.createExport(t, path, "cowboys", withLegacySecret)
	}
	first := c.export(t, l.first, "cowboys", settledLegacy)
	c.export(t, l.second, "cowboys", settledLegacy)
	l.hash = first.Status.IdentityHash

	var err error
	l.inception, err = identity.LegacyInception([]byte(legacyKey))
	require.NoError(t, err)

	c.bind(t, l.consumers[0], l.first, "cowboys")
	c.createCowboy(t, l.consumers[0], "luke")
	c.bind(t, l.consumers[1], l.second, "cowboys")
	c.createCowboy(t, l.consumers[1], "lucky")
	return l
}

// certificationFor returns the seal that ties a legacy hash to its inception event.
func certificationFor(t *testing.T, hash string, inception identity.Event) identity.Seal {
	t.Helper()
	digest, err := identity.Digest(inception)
	require.NoError(t, err)
	return identity.Seal{
		Type:         identity.SealCertification,
		IdentityHash: hash,
		Digest:       digest,
	}
}

// cacheReplica is the replica of an APIExport in the cache server, written with the
// credentials of the cache server itself: what an attacker with write access to the
// cache server can do.
type cacheReplica struct {
	client dynamic.ResourceInterface
	name   string
}

// newCacheReplica returns the replica of the APIExport name of a workspace on a shard.
func (c clients) newCacheReplica(t *testing.T, workspace *tenancyv1alpha1.Workspace, path logicalcluster.Path, name string) cacheReplica {
	t.Helper()
	shard := kcptesting.WorkspaceShardOrDie(t, c.cfg, workspace)
	// The cache server of a sharded test server writes its kubeconfig next to the
	// directory of the front proxy.
	kubeconfig := filepath.Join(c.server.CADirectory(), "..", ".kcp-cache", "cache.kubeconfig")
	cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	require.NoError(t, err)
	cfg = rest.CopyConfig(cfg)
	cfg.Host += "/services/cache/shards/" + shard.Name + "/clusters/" + c.clusterName(t, path)

	client, err := dynamic.NewForConfig(cfg)
	require.NoError(t, err)
	return cacheReplica{
		client: client.Resource(apisv1alpha2.SchemeGroupVersion.WithResource("apiexports")),
		name:   name,
	}
}

// replaceLog replaces the log in the replica.
func (replica cacheReplica) replaceLog(ctx context.Context, events []identity.Event) error {
	object, err := replica.client.Get(ctx, replica.name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	log, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&identityv1alpha1.HolderStatus{Log: identity.EventsToAPI(events)})
	if err != nil {
		return err
	}
	if err := unstructured.SetNestedField(object.Object, log["log"], "status", "identity", "log"); err != nil {
		return err
	}
	_, err = replica.client.Update(ctx, object, metav1.UpdateOptions{})
	return err
}

// TestCertification covers F16, S18 and A9: a legacy identity is unverified until the
// platform log certifies its inception event; before that a log from another inception
// event in a replica invalidates it, and the certification restores it; after that
// such a log is refused.
//
//nolint:paralleltest // starts a sharded-test-server on fixed ports, see framework.PrivateShardedKcpServer.
func TestCertification(t *testing.T) {
	framework.Suite(t, framework.SerialSuite)

	file := filepath.Join(t.TempDir(), "identity-platform-log.json")
	c := newClients(t, framework.PrivateShardedKcpServer(t, 2, "--shard-identity-platform-log-file="+file))
	l := newLegacy(t, c)
	replica := c.newCacheReplica(t, l.secondWS, l.second, "cowboys")

	t.Log("A legacy identity is served and says that its log is unverified")
	for _, path := range []logicalcluster.Path{l.first, l.second} {
		export := c.export(t, path, "cowboys", hasReason(identityv1alpha1.LogVerified, identityv1alpha1.LogUncertifiedReason))
		assert.Equal(t, identityv1alpha1.LogStatusUnverified, export.Status.Identity.LogStatus)
		assert.Equal(t, l.hash, export.Status.IdentityHash, "the hash is the hash of the legacy key, as without logs")
		assert.True(t, conditions.IsTrue(export, apisv1alpha2.APIExportIdentityValid))
	}

	// The attacker has an inception event of its own that names an export of its own.
	attackerWorkspace := c.newWorkspace(t)
	foreign := inceptionNaming(t, c.reference(t, attackerWorkspace, "cowboys"))

	t.Log("A9: a log from another inception event in a replica invalidates the uncertified identity")
	require.Eventually(t, func() bool {
		// The shard of the holder writes its replica back, so the attacker writes again.
		if err := replica.replaceLog(t.Context(), []identity.Event{foreign}); err != nil {
			return false
		}
		export, err := c.kcp.Cluster(l.first).ApisV1alpha2().APIExports().Get(t.Context(), "cowboys", metav1.GetOptions{})
		if err != nil {
			return false
		}
		invalid, _ := hasReason(apisv1alpha2.APIExportIdentityValid, identityv1alpha1.ForkedReason)(export)
		return invalid
	}, wait.ForeverTestTimeout, pollInterval, "the holder on the other shard sees two logs for one legacy hash")
	invalid := c.export(t, l.first, "cowboys", hasReason(apisv1alpha2.APIExportIdentityValid, identityv1alpha1.ForkedReason))
	assert.Empty(t, invalid.Status.Identity.Log, "no inception event can be told to be the right one")
	assert.Len(t, invalid.Status.Identity.Fork, 2, "both inception events are kept as evidence")

	t.Log("F16, A9: the platform log certifies the inception event of the legacy key: the identity is valid and verified on both shards")
	platform := newPlatformLog(t)
	platform.seal(certificationFor(t, l.hash, l.inception))
	platform.write(file)
	for _, path := range []logicalcluster.Path{l.first, l.second} {
		export := c.export(t, path, "cowboys", func(export *apisv1alpha2.APIExport) (bool, string) {
			if ok, reason := identityValid(export); !ok {
				return false, reason
			}
			return conditions.IsTrue(export, identityv1alpha1.LogVerified), "the log is not verified yet"
		})
		assert.Equal(t, identityv1alpha1.LogStatusCertified, export.Status.Identity.LogStatus)
		assert.Equal(t, l.hash, export.Status.IdentityHash)
		assert.Empty(t, export.Status.Identity.Fork)
		require.Len(t, export.Status.Identity.Log, 1)
	}
	for index, consumer := range l.consumers {
		c.binding(t, consumer, "cowboys", pinnedAt(0))
		_, err := c.wildwest.WildwestV1alpha1().Cluster(consumer).Cowboys("default").Get(t.Context(), []string{"luke", "lucky"}[index], metav1.GetOptions{})
		require.NoError(t, err)
	}

	t.Log("S18: with the certification a log from another inception event in a replica is refused")
	require.NoError(t, replica.replaceLog(t.Context(), []identity.Event{foreign}))
	c.never(t, l.first, "cowboys", func(export *apisv1alpha2.APIExport) bool {
		// The attacker keeps writing while the test watches the other holder.
		_ = replica.replaceLog(t.Context(), []identity.Event{foreign})
		return !conditions.IsTrue(export, apisv1alpha2.APIExportIdentityValid) ||
			len(export.Status.Identity.Fork) != 0 ||
			len(export.Status.Identity.Log) != 1
	}, "the certification names the inception event, another one does not count")
	c.export(t, l.second, "cowboys", settledLegacy)
}

// inceptionNaming returns an inception event with keys of its own that names the member.
func inceptionNaming(t *testing.T, member identityv1alpha1.HolderReference) identity.Event {
	t.Helper()
	next, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return signedInception(t, identity.Inception{
		Version:        identity.FormatVersion,
		Algorithm:      identity.AlgorithmEd25519SHA256,
		NextKeyDigests: []string{identity.KeyDigest(next)},
		Members:        []identity.HolderReference{identity.ReferenceFromAPI(member)},
	})
}
