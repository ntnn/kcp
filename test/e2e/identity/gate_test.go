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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/rest"

	kcpdynamic "github.com/kcp-dev/client-go/dynamic"
	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	"github.com/kcp-dev/sdk/apis/core"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	kcpclientset "github.com/kcp-dev/sdk/client/clientset/versioned/cluster"
	kcptesting "github.com/kcp-dev/sdk/testing"
	kcptestinghelpers "github.com/kcp-dev/sdk/testing/helpers"
	kcptestingserver "github.com/kcp-dev/sdk/testing/server"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/test/e2e/fixtures/apifixtures"
	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// sheriffsGroup is the API group of the export the tests serve instances of.
const sheriffsGroup = "identity.sheriffs.dev"

// gatedServer is a kcp server that is restarted on the same data with other feature gates.
type gatedServer struct {
	t *testing.T
	// serverT keeps the cleanups of the server processes until the test is over.
	serverT *lateCleanupT

	artifactDir, dataDir string
	// port stays the same over restarts, so that workspace fixtures can clean up.
	port string

	running kcptestingserver.RunningServer
}

func newGatedServer(t *testing.T) *gatedServer {
	t.Helper()

	artifactDir, dataDir, err := kcptestingserver.ScratchDirs(t)
	require.NoError(t, err)
	port, err := kcptestingserver.GetFreePort(t)
	require.NoError(t, err)

	serverT := &lateCleanupT{T: t}
	// Registered first, so it runs last: the workspace fixtures need the last server to delete their workspaces.
	t.Cleanup(serverT.runCleanups)

	return &gatedServer{
		t:           t,
		serverT:     serverT,
		artifactDir: artifactDir,
		dataDir:     dataDir,
		port:        port,
	}
}

// start stops a running server and starts it again with the IdentityStatements gate on or off.
func (server *gatedServer) start(identityStatements bool) clients {
	server.t.Helper()

	if server.running != nil {
		server.running.Stop()
	}

	require.Contains(server.t, framework.TestFeatureGates, "IdentityStatements=true")
	gates := framework.TestFeatureGates
	if !identityStatements {
		gates = strings.ReplaceAll(gates, "IdentityStatements=true", "IdentityStatements=false")
	}

	server.running = kcptesting.PrivateKcpServer(server.serverT,
		kcptestingserver.WithScratchDirectories(server.artifactDir, server.dataDir),
		kcptestingserver.WithCustomArguments(
			"--secure-port="+server.port,
			"--feature-gates="+gates,
		),
	)
	return newClients(server.t, server.config())
}

// config returns the client config of the shard admin.
// Its token is the only one that stays valid over a restart.
func (server *gatedServer) config() *rest.Config {
	return server.running.RootShardSystemMasterBaseConfig(server.t)
}

// workspace creates a workspace as kcp-admin, like every test does,
// and deletes it with the credentials that survive a restart.
func (server *gatedServer) workspace(c clients, parent logicalcluster.Path, options ...kcptesting.UnprivilegedWorkspaceOption) logicalcluster.Path {
	server.t.Helper()

	creator, err := kcpclientset.NewForConfig(server.running.BaseConfig(server.t))
	require.NoError(server.t, err)
	workspace := kcptesting.NewLowLevelWorkspaceFixture(server.t, creator, c.kcp, parent, options...)
	return parent.Join(workspace.Name)
}

// lateCleanupT is a testing.T whose cleanups run when runCleanups is called.
type lateCleanupT struct {
	*testing.T

	// mu protects cleanups.
	mu       sync.Mutex
	cleanups []func()
}

func (t *lateCleanupT) Cleanup(cleanup func()) {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.cleanups = append(t.cleanups, cleanup)
}

func (t *lateCleanupT) runCleanups() {
	t.mu.Lock()
	cleanups := slices.Clone(t.cleanups)
	t.mu.Unlock()

	for _, cleanup := range slices.Backward(cleanups) {
		cleanup()
	}
}

// F1, F2, F9, F10: an identity created with the gate off keeps its hash when the gate is turned on,
// its master key is replaced, and all of it survives a restart.
//
//nolint:paralleltest // the serial suite runs one server at a time
func TestIdentityStatementsGate(t *testing.T) {
	framework.Suite(t, framework.SerialSuite)

	server := newGatedServer(t)

	t.Log("Start with the IdentityStatements gate off")
	c := server.start(false)
	orgPath := server.workspace(c, core.RootCluster.Path(), kcptesting.WithType(core.RootCluster.Path(), "organization"))
	providerPath := server.workspace(c, orgPath)
	copyPath := server.workspace(c, orgPath)
	consumerPath := server.workspace(c, orgPath)

	apifixtures.CreateSheriffsSchemaAndExport(t.Context(), t, providerPath, c.kcp, sheriffsGroup, "sheriffs of the provider")
	legacy := c.eventuallyExport(t, providerPath, sheriffsGroup, identityValid)

	// F2
	t.Log("With the gate off the identity is the hash of the legacy key and nothing is signed")
	secret, err := c.kube.Cluster(providerPath).CoreV1().Secrets(secretNamespace).Get(t.Context(), sheriffsGroup, metav1.GetOptions{})
	require.NoError(t, err)
	legacyHash, err := identity.IdentityHash(secret)
	require.NoError(t, err)
	require.Equal(t, legacyHash, legacy.Status.IdentityHash)
	require.Nil(t, legacy.Status.Identity, "no status.identity with the gate off")
	require.Nil(t, conditions.Get(legacy, identityv1alpha1.IdentityAnchorVerified))
	require.NotContains(t, secret.Data, identity.SecretKeyMaster)

	t.Log("A consumer binds and creates an instance")
	apifixtures.BindToExport(t.Context(), t, providerPath, sheriffsGroup, consumerPath, c.kcp)
	createSheriff(t, server.config(), consumerPath, "before-the-gate")

	t.Log("A second export shares the identity through a copy of the secret")
	c.copySecret(t, providerPath, copyPath, sheriffsGroup)
	c.createExport(t, copyPath, sheriffsGroup, &apisv1alpha2.Identity{SecretRef: secretRef(sheriffsGroup)})
	require.Equal(t, legacyHash, c.eventuallyExport(t, copyPath, sheriffsGroup, identityValid).Status.IdentityHash)

	// F1
	t.Log("Restart with the IdentityStatements gate on")
	c = server.start(true)

	legacy = c.eventuallyExport(t, providerPath, sheriffsGroup, func(export *apisv1alpha2.APIExport) (bool, string) {
		if export.Status.Identity == nil || export.Status.Identity.PossessionProof == nil {
			return false, "no possession proof published yet"
		}
		return identityValid(export)
	})
	assert.Equal(t, legacyHash, legacy.Status.IdentityHash, "the hash of an existing identity does not change")
	derived, err := identity.LegacyMasterKey(secret)
	require.NoError(t, err)
	assert.Equal(t, []byte(identity.PublicKey(derived)), legacy.Status.Identity.Anchor, "the anchor is derived from the legacy key")
	assert.Nil(t, legacy.Status.Identity.Current, "no statement is written by turning the gate on")
	assert.Empty(t, legacy.Status.Identity.Chain)
	unverified := conditions.Get(legacy, identityv1alpha1.IdentityAnchorVerified)
	require.NotNil(t, unverified)
	assert.Equal(t, corev1.ConditionFalse, unverified.Status)
	assert.Equal(t, identityv1alpha1.IdentityAnchorUnverifiedReason, unverified.Reason)

	t.Log("The existing identity is served as before")
	requireSheriff(t, server.config(), consumerPath, "before-the-gate")
	createSheriff(t, server.config(), consumerPath, "after-the-gate")
	shared := c.eventuallyExport(t, copyPath, sheriffsGroup, func(export *apisv1alpha2.APIExport) (bool, string) {
		if export.Status.Identity == nil || export.Status.Identity.PossessionProof == nil {
			return false, "no possession proof published yet"
		}
		return identityValid(export)
	})
	assert.Equal(t, legacy.Status.Identity.Anchor, shared.Status.Identity.Anchor, "both holders of the legacy key derive one anchor")

	// F9
	t.Log("Replace the master key on the provider")
	c.patchExport(t, providerPath, sheriffsGroup, newMasterKeyPatch)
	replaced := c.eventuallyExport(t, providerPath, sheriffsGroup, func(export *apisv1alpha2.APIExport) (bool, string) {
		if _, requested := export.Annotations[identityv1alpha1.NewMasterKeyAnnotation]; requested {
			return false, "the request is still pending"
		}
		if len(export.Status.Identity.Chain) != 1 || export.Status.Identity.KeyOffer != nil {
			return false, "the transition is not complete"
		}
		return identityValid(export)
	})
	assert.Equal(t, legacyHash, replaced.Status.IdentityHash, "the hash stays while the master key is replaced")
	assert.Equal(t, legacy.Status.Identity.Anchor, replaced.Status.Identity.Anchor)
	assert.NotEqual(t, legacy.Status.Identity.PossessionProof, replaced.Status.Identity.PossessionProof, "the proof is made with the new key")

	secret, err = c.kube.Cluster(providerPath).CoreV1().Secrets(secretNamespace).Get(t.Context(), sheriffsGroup, metav1.GetOptions{})
	require.NoError(t, err)
	master, err := identity.ReadKey(secret, identity.SecretKeyMaster)
	require.NoError(t, err)
	assert.Equal(t, replaced.Status.Identity.Chain[0].NextMasterKey, []byte(identity.PublicKey(master)))
	assert.NotContains(t, secret.Data, identity.SecretKeyNextMaster)
	assert.Contains(t, secret.Data, apisv1alpha1.SecretKeyAPIExportIdentity, "the legacy key stays")

	t.Log("The copy of the old secret stops being a member")
	stale := c.eventuallyExport(t, copyPath, sheriffsGroup, identityIs(corev1.ConditionFalse, identityv1alpha1.IdentityNotMemberReason))
	assert.Equal(t, legacyHash, stale.Status.IdentityHash)
	requireSheriff(t, server.config(), consumerPath, "after-the-gate")

	// F10
	t.Log("Restart with the gate on: nothing changes")
	c = server.start(true)
	restarted := c.eventuallyExport(t, providerPath, sheriffsGroup, identityValid)
	assert.Equal(t, replaced.Status.Identity, restarted.Status.Identity, "the state of the identity survives a restart")
	assert.Equal(t, legacyHash, restarted.Status.IdentityHash)
	c.eventuallyExport(t, copyPath, sheriffsGroup, identityIs(corev1.ConditionFalse, identityv1alpha1.IdentityNotMemberReason))
	requireSheriff(t, server.config(), consumerPath, "before-the-gate")
	createSheriff(t, server.config(), consumerPath, "after-the-restart")
}

// sheriffs is the resource of the export the tests serve instances of.
var sheriffs = schema.GroupVersionResource{
	Group:    sheriffsGroup,
	Version:  "v1",
	Resource: "sheriffs",
}

// createSheriff creates an instance in the workspace. A new binding is served asynchronously.
func createSheriff(t *testing.T, cfg *rest.Config, path logicalcluster.Path, name string) {
	t.Helper()

	dynamicClient, err := kcpdynamic.NewForConfig(cfg)
	require.NoError(t, err)
	sheriff := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": sheriffsGroup + "/v1",
			"kind":       "Sheriff",
			"metadata": map[string]any{
				"name": name,
			},
		},
	}
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		_, err := dynamicClient.Cluster(path).Resource(sheriffs).Namespace("default").Create(t.Context(), sheriff, metav1.CreateOptions{})
		if err != nil {
			return false, err.Error()
		}
		return true, ""
	}, wait.ForeverTestTimeout, 100*time.Millisecond, "creating sheriff %s|%s", path, name)
}

// requireSheriff requires that the instance is served in the workspace. Serving starts asynchronously after a restart.
func requireSheriff(t *testing.T, cfg *rest.Config, path logicalcluster.Path, name string) {
	t.Helper()

	dynamicClient, err := kcpdynamic.NewForConfig(cfg)
	require.NoError(t, err)
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		_, err := dynamicClient.Cluster(path).Resource(sheriffs).Namespace("default").Get(t.Context(), name, metav1.GetOptions{})
		if err != nil {
			return false, err.Error()
		}
		return true, ""
	}, wait.ForeverTestTimeout, 100*time.Millisecond, "sheriff %s|%s is not served", path, name)
}
