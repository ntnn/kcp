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
	"embed"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/restmapper"

	kcpdynamic "github.com/kcp-dev/client-go/dynamic"
	kcpkubernetesclientset "github.com/kcp-dev/client-go/kubernetes"
	"github.com/kcp-dev/logicalcluster/v3"
	adminv1alpha1 "github.com/kcp-dev/sdk/apis/admin/v1alpha1"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	"github.com/kcp-dev/sdk/apis/core"
	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	tenancyv1alpha1 "github.com/kcp-dev/sdk/apis/tenancy/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	kcpversionedclientset "github.com/kcp-dev/sdk/client/clientset/versioned"
	kcpclientset "github.com/kcp-dev/sdk/client/clientset/versioned/cluster"
	"github.com/kcp-dev/sdk/identity"
	kcptesting "github.com/kcp-dev/sdk/testing"
	kcptestinghelpers "github.com/kcp-dev/sdk/testing/helpers"
	kcptestingserver "github.com/kcp-dev/sdk/testing/server"

	"github.com/kcp-dev/kcp/config/helpers"
	wildwestv1alpha1 "github.com/kcp-dev/kcp/test/e2e/fixtures/wildwest/apis/wildwest/v1alpha1"
	wildwestclientset "github.com/kcp-dev/kcp/test/e2e/fixtures/wildwest/client/clientset/versioned/cluster"
)

//go:embed *.yaml
var testFiles embed.FS

const (
	// cowboysSchema is the APIResourceSchema the test exports serve.
	cowboysSchema = "today.cowboys.wildwest.dev"
	// secretNamespace is where the controller creates the secret of an APIExport.
	secretNamespace = "kcp-system"
	// settleTime is how long a test watches that something does not happen.
	settleTime   = 5 * time.Second
	pollInterval = 100 * time.Millisecond
)

// clients are the clients of one server, all as kcp-admin through the front proxy.
type clients struct {
	server kcptestingserver.RunningServer
	// cfg is what the clients authenticate with.
	cfg      *rest.Config
	kcp      kcpclientset.ClusterInterface
	kube     kcpkubernetesclientset.ClusterInterface
	dynamic  kcpdynamic.ClusterInterface
	wildwest wildwestclientset.ClusterInterface
}

func newClients(t *testing.T, server kcptestingserver.RunningServer) clients {
	t.Helper()
	return newClientsFor(t, server, server.BaseConfig(t))
}

// newClientsFor returns the clients of a server that authenticate as cfg does.
func newClientsFor(t *testing.T, server kcptestingserver.RunningServer, cfg *rest.Config) clients {
	t.Helper()

	kcpClient, err := kcpclientset.NewForConfig(cfg)
	require.NoError(t, err)
	kubeClient, err := kcpkubernetesclientset.NewForConfig(cfg)
	require.NoError(t, err)
	dynamicClient, err := kcpdynamic.NewForConfig(cfg)
	require.NoError(t, err)
	wildwestClient, err := wildwestclientset.NewForConfig(cfg)
	require.NoError(t, err)

	return clients{
		server:   server,
		cfg:      cfg,
		kcp:      kcpClient,
		kube:     kubeClient,
		dynamic:  dynamicClient,
		wildwest: wildwestClient,
	}
}

// restartable is a private kcp that tests restart with other flags on the same data.
type restartable struct {
	t           *testing.T
	artifactDir string
	dataDir     string
	port        string
	server      kcptestingserver.RunningServer
}

// newRestartable prepares a private kcp. The test must not be parallel.
func newRestartable(t *testing.T) *restartable {
	t.Helper()
	// Workspace fixtures delete their workspace when the test ends, as kcp-admin.
	// After a restart that token is gone and the last server is stopped before they run.
	// The data of a private server is thrown away anyway.
	t.Setenv("PRESERVE", "true")

	artifactDir, dataDir, err := kcptestingserver.ScratchDirs(t)
	require.NoError(t, err)
	// The kubeconfig in the data directory names the port of the first start.
	port, err := kcptestingserver.GetFreePort(t)
	require.NoError(t, err)
	return &restartable{
		t:           t,
		artifactDir: artifactDir,
		dataDir:     dataDir,
		port:        port,
	}
}

// start stops the server if it runs and starts it with args. The clients authenticate
// as shard admin: the token of kcp-admin changes with every start and the server
// fixture reads the kubeconfig of the first start.
func (r *restartable) start(args ...string) clients {
	r.t.Helper()
	if r.server != nil {
		r.server.Stop()
	}
	r.server = kcptesting.PrivateKcpServer(r.t,
		kcptestingserver.WithScratchDirectories(r.artifactDir, r.dataDir),
		kcptestingserver.WithCustomArguments(append([]string{"--secure-port=" + r.port}, args...)...),
	)
	return newClientsFor(r.t, r.server, r.server.RootShardSystemMasterBaseConfig(r.t))
}

// newWorkspace creates a workspace below a new organization.
func (c clients) newWorkspace(t *testing.T, options ...kcptesting.UnprivilegedWorkspaceOption) logicalcluster.Path {
	t.Helper()
	orgPath, _ := kcptesting.NewWorkspaceFixture(t, c.server, core.RootCluster.Path(), kcptesting.WithType(core.RootCluster.Path(), "organization"))
	path, _ := kcptesting.NewWorkspaceFixture(t, c.server, orgPath, options...)
	return path
}

// newWorkspaceOn creates a workspace below a new organization and returns the workspace too,
// which names the shard it lives on.
func (c clients) newWorkspaceOn(t *testing.T, options ...kcptesting.UnprivilegedWorkspaceOption) (logicalcluster.Path, *tenancyv1alpha1.Workspace) {
	t.Helper()
	orgPath, _ := kcptesting.NewWorkspaceFixture(t, c.server, core.RootCluster.Path(), kcptesting.WithType(core.RootCluster.Path(), "organization"))
	return kcptesting.NewWorkspaceFixture(t, c.server, orgPath, options...)
}

// virtualWorkspace returns the wildwest client of the virtual workspace of the APIExport
// name in the provider workspace, on the shard the consumer workspace lives on.
// The URL is built from the shard, not read from an APIExportEndpointSlice: the tests
// also ask a virtual workspace that must not be served.
func (c clients) virtualWorkspace(t *testing.T, provider logicalcluster.Path, name string, consumer *tenancyv1alpha1.Workspace) wildwestclientset.ClusterInterface {
	t.Helper()
	shard := kcptesting.WorkspaceShardOrDie(t, c.cfg, consumer)
	require.NotEmpty(t, shard.Spec.VirtualWorkspaceURL)

	vwCfg := rest.CopyConfig(c.cfg)
	vwCfg.Host = shard.Spec.VirtualWorkspaceURL + "/services/apiexport/" + c.clusterName(t, provider) + "/" + name
	client, err := wildwestclientset.NewForConfig(vwCfg)
	require.NoError(t, err)
	return client
}

// cowboysThrough lists the cowboys of all consumers through a virtual workspace.
func cowboysThrough(t *testing.T, virtualWorkspace wildwestclientset.ClusterInterface) ([]string, error) {
	t.Helper()
	list, err := virtualWorkspace.WildwestV1alpha1().Cowboys().List(t.Context(), metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(list.Items))
	for _, cowboy := range list.Items {
		names = append(names, cowboy.Name)
	}
	return names, nil
}

// binding returns the APIBinding named name in the consumer workspace once check accepts it.
func (c clients) binding(t *testing.T, consumer logicalcluster.Path, name string, check func(*apisv1alpha2.APIBinding) (bool, string)) *apisv1alpha2.APIBinding {
	t.Helper()
	var found *apisv1alpha2.APIBinding
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		binding, err := c.kcp.Cluster(consumer).ApisV1alpha2().APIBindings().Get(t.Context(), name, metav1.GetOptions{})
		if err != nil {
			return false, err.Error()
		}
		found = binding
		return check(binding)
	}, wait.ForeverTestTimeout, pollInterval)
	return found
}

// shardAdmin returns the clients of system:masters on the shard the workspace lives on.
// They write what no user can, the status of an APIExport: the tests use them for
// what an attacker with write access below the API does.
func (c clients) shardAdmin(t *testing.T, workspace *tenancyv1alpha1.Workspace) clients {
	t.Helper()
	shard := kcptesting.WorkspaceShardOrDie(t, c.cfg, workspace)
	return newClientsFor(t, c.server, c.server.ShardSystemMasterBaseConfig(t, shard.Name))
}

// copySecret copies the identity secret of the APIExport name from one workspace to another.
func (c clients) copySecret(t *testing.T, from, to logicalcluster.Path, name string) *corev1.Secret {
	t.Helper()
	secret := c.secret(t, from, name)
	_, err := c.kube.Cluster(to).CoreV1().Namespaces().Create(t.Context(), &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: secretNamespace},
	}, metav1.CreateOptions{})
	require.True(t, err == nil || apierrors.IsAlreadyExists(err), "creating namespace %s: %v", secretNamespace, err)
	_, err = c.kube.Cluster(to).CoreV1().Secrets(secretNamespace).Create(t.Context(), &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Data:       secret.Data,
	}, metav1.CreateOptions{})
	require.NoError(t, err)
	return secret
}

// withSecret makes an APIExport reference the identity secret named like itself.
func withSecret(export *apisv1alpha2.APIExport) {
	export.Spec.Identity = &apisv1alpha2.Identity{
		SecretRef: &corev1.SecretReference{
			Namespace: secretNamespace,
			Name:      export.Name,
		},
	}
}

// setLog writes events into the status of the APIExport name in the logical cluster,
// as only system:masters can. A shard is asked by logical cluster name, it does not
// resolve workspace paths.
func (c clients) setLog(t *testing.T, clusterName, name string, events []identity.Event) {
	t.Helper()
	cluster := logicalcluster.NewPath(clusterName)
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		export, err := c.kcp.Cluster(cluster).ApisV1alpha2().APIExports().Get(t.Context(), name, metav1.GetOptions{})
		if err != nil {
			return false, err.Error()
		}
		if export.Status.Identity == nil {
			export.Status.Identity = &identityv1alpha1.HolderStatus{}
		}
		export.Status.Identity.Log = identity.EventsToAPI(events)
		_, err = c.kcp.Cluster(cluster).ApisV1alpha2().APIExports().UpdateStatus(t.Context(), export, metav1.UpdateOptions{})
		return err == nil, fmt.Sprintf("writing the status: %v", err)
	}, wait.ForeverTestTimeout, pollInterval)
}

// platformLog is the platform log of identities of a private server. The test is the
// instance admin: it holds the platform keys, seals, and writes the files of the shards.
type platformLog struct {
	t    *testing.T
	log  identity.Log
	next ed25519.PrivateKey
}

// newPlatformLog starts a platform log. It is written nowhere yet.
func newPlatformLog(t *testing.T) *platformLog {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	nextPublic, next, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	inception, err := identity.Sign(identity.Event{Inception: &identity.Inception{
		Version:        identity.FormatVersion,
		Algorithm:      identity.AlgorithmEd25519SHA256,
		PublicKey:      public,
		NextKeyDigests: []string{identity.KeyDigest(nextPublic)},
	}}, private)
	require.NoError(t, err)
	return &platformLog{
		t:    t,
		log:  identity.Log{Events: []identity.Event{inception}},
		next: next,
	}
}

// signedInception returns an inception event with the body, signed by a new key
// the body is made to name.
func signedInception(t *testing.T, body identity.Inception) identity.Event {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	body.PublicKey = public
	event, err := identity.Sign(identity.Event{Inception: &body}, private)
	require.NoError(t, err)
	return event
}

// event returns the next event of the platform log with the seals, signed by the next
// platform key, and the key that follows. It does not add the event: two calls give
// two events at one position, which is what a stolen platform key does.
func (p *platformLog) event(seals ...identity.Seal) (identity.Event, ed25519.PrivateKey) {
	p.t.Helper()
	previous, err := identity.Digest(p.log.Events[len(p.log.Events)-1])
	require.NoError(p.t, err)
	public, _ := p.next.Public().(ed25519.PublicKey)
	followingPublic, following, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(p.t, err)

	event, err := identity.Sign(identity.Event{Rotate: &identity.Rotate{
		Version:        identity.FormatVersion,
		Algorithm:      identity.AlgorithmEd25519SHA256,
		Sequence:       int64(len(p.log.Events)),
		Previous:       previous,
		PublicKey:      public,
		NextKeyDigests: []string{identity.KeyDigest(followingPublic)},
		Seals:          seals,
	}}, p.next)
	require.NoError(p.t, err)
	return event, following
}

// seal adds an event with the seals to the platform log.
func (p *platformLog) seal(seals ...identity.Seal) {
	p.t.Helper()
	event, following := p.event(seals...)
	p.log.Events = append(p.log.Events, event)
	p.next = following
}

// head returns the position and the digest of the last event.
func (p *platformLog) head() (int64, string) {
	p.t.Helper()
	digest, err := identity.Digest(p.log.Events[len(p.log.Events)-1])
	require.NoError(p.t, err)
	return int64(len(p.log.Events)) - 1, digest
}

// write stores the platform log, and extra events next to it, in the file at path.
// The file is replaced in one step: a shard never reads half a file.
func (p *platformLog) write(path string, extra ...identity.Event) {
	p.t.Helper()
	writePlatformLog(p.t, path, identity.Log{Events: append(slices.Clone(p.log.Events), extra...)})
}

func writePlatformLog(t *testing.T, path string, log identity.Log) {
	t.Helper()
	data, err := identity.MarshalPlatformLog(log)
	require.NoError(t, err)
	temporary := path + ".tmp"
	require.NoError(t, os.WriteFile(temporary, data, 0o600))
	require.NoError(t, os.Rename(temporary, path))
}

// recoveryFor returns a recovery event that replaces the event after previous in the log
// of an identity, names the members and commits to the key with the digest.
func recoveryFor(t *testing.T, previous identity.Event, nextKeyDigest string, members ...identityv1alpha1.HolderReference) identity.Event {
	t.Helper()
	digest, err := identity.Digest(previous)
	require.NoError(t, err)
	sequence := int64(1)
	switch {
	case previous.Rotate != nil:
		sequence = previous.Rotate.Sequence + 1
	case previous.Recovery != nil:
		sequence = previous.Recovery.Sequence + 1
	}
	named := make([]identity.HolderReference, 0, len(members))
	for _, member := range members {
		named = append(named, identity.ReferenceFromAPI(member))
	}
	return identity.Event{Recovery: &identity.Recovery{
		Version:        identity.FormatVersion,
		Algorithm:      identity.AlgorithmEd25519SHA256,
		Sequence:       sequence,
		Previous:       digest,
		NextKeyDigests: []string{nextKeyDigest},
		Members:        named,
	}}
}

// recoverySealFor returns the seal that authorises a recovery event of the identity.
func recoverySealFor(t *testing.T, hash string, recovery identity.Event) identity.Seal {
	t.Helper()
	digest, err := identity.Digest(recovery)
	require.NoError(t, err)
	return identity.Seal{
		Type:         identity.SealRecovery,
		IdentityHash: hash,
		Sequence:     recovery.Recovery.Sequence,
		Digest:       digest,
	}
}

// shardStatus returns the Shard object of a shard, read on that shard, once check accepts it.
func (c clients) shardStatus(t *testing.T, shard string, check func(*corev1alpha1.Shard) (bool, string)) *corev1alpha1.Shard {
	t.Helper()
	admin := newClientsFor(t, c.server, c.server.ShardSystemMasterBaseConfig(t, shard))
	var found *corev1alpha1.Shard
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		object, err := admin.kcp.Cluster(logicalcluster.NewPath("system:shard")).CoreV1alpha1().Shards().Get(t.Context(), shard, metav1.GetOptions{})
		if err != nil {
			return false, err.Error()
		}
		found = object
		return check(object)
	}, wait.ForeverTestTimeout, pollInterval)
	return found
}

// publishes accepts a Shard that applies the platform log up to its head
// and has the reason on its IdentityPlatformLogConsistent condition, "" for true.
func (p *platformLog) publishes(reason string) func(*corev1alpha1.Shard) (bool, string) {
	return func(shard *corev1alpha1.Shard) (bool, string) {
		sequence, digest := p.head()
		published := shard.Status.IdentityPlatformLog
		if published == nil || published.Sequence != sequence || published.Digest != digest {
			return false, fmt.Sprintf("the shard publishes %+v, expected position %d", published, sequence)
		}
		return consistentWith(reason)(shard)
	}
}

// consistentWith accepts a Shard with the reason on its IdentityPlatformLogConsistent
// condition, "" for a true condition.
func consistentWith(reason string) func(*corev1alpha1.Shard) (bool, string) {
	return func(shard *corev1alpha1.Shard) (bool, string) {
		condition := conditions.Get(shard, corev1alpha1.ShardIdentityPlatformLogConsistent)
		if condition == nil {
			return false, "IdentityPlatformLogConsistent is not set"
		}
		if reason == "" {
			return condition.Status == corev1.ConditionTrue, fmt.Sprintf("IdentityPlatformLogConsistent is %s: %s", condition.Status, condition.Message)
		}
		return condition.Reason == reason, fmt.Sprintf("IdentityPlatformLogConsistent has reason %q", condition.Reason)
	}
}

// adminView returns the view of an identity in the Admin workspace once check accepts it.
func (c clients) adminView(t *testing.T, hash string, check func(*adminv1alpha1.APIIdentity) (bool, string)) *adminv1alpha1.APIIdentity {
	t.Helper()
	vwCfg := rest.CopyConfig(c.server.BaseConfig(t))
	vwURL, err := url.Parse(vwCfg.Host)
	require.NoError(t, err)
	vwURL.Path = "/services/admin"
	vwCfg.Host = vwURL.String()
	client, err := kcpversionedclientset.NewForConfig(vwCfg)
	require.NoError(t, err)

	var found *adminv1alpha1.APIIdentity
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		entry, err := client.AdminV1alpha1().APIIdentities().Get(t.Context(), hash, metav1.GetOptions{})
		if err != nil {
			return false, err.Error()
		}
		found = entry
		return check(entry)
	}, wait.ForeverTestTimeout, pollInterval)
	return found
}

// clusterName returns the name of the logical cluster behind a workspace path.
func (c clients) clusterName(t *testing.T, path logicalcluster.Path) string {
	t.Helper()
	cluster, err := c.kcp.Cluster(path).CoreV1alpha1().LogicalClusters().Get(t.Context(), "cluster", metav1.GetOptions{})
	require.NoError(t, err)
	return logicalcluster.From(cluster).String()
}

// reference names the APIExport name in the workspace path the way a log does.
func (c clients) reference(t *testing.T, path logicalcluster.Path, name string) identityv1alpha1.HolderReference {
	t.Helper()
	return identityv1alpha1.HolderReference{
		Group:    "apis.kcp.io",
		Resource: "apiexports",
		Cluster:  c.clusterName(t, path),
		Name:     name,
	}
}

// runCLI runs "kubectl-kcp identity" with the arguments and returns what it printed.
func runCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	binaries, err := kcptestinghelpers.RepositoryBinDir()
	require.NoError(t, err)
	command := append([]string{"identity"}, args...)
	output, err := exec.CommandContext(t.Context(), filepath.Join(binaries, "kubectl-kcp"), command...).CombinedOutput()
	t.Logf("kubectl-kcp %s:\n%s", strings.Join(command, " "), output)
	return string(output), err
}

// cli runs "kubectl-kcp identity" with the arguments as kcp-admin in the workspace
// and returns what it printed.
func (c clients) cli(t *testing.T, workspace logicalcluster.Path, args ...string) (string, error) {
	t.Helper()
	return runCLI(t, append(args, "--kubeconfig="+c.server.KubeconfigPath(), "--workspace=:"+workspace.String())...)
}

// installSchema installs the cowboys APIResourceSchema into the workspace.
func (c clients) installSchema(t *testing.T, path logicalcluster.Path) {
	t.Helper()
	mapper := restmapper.NewDeferredDiscoveryRESTMapper(memory.NewMemCacheClient(c.kcp.Cluster(path).Discovery()))
	err := helpers.CreateResourceFromFS(t.Context(), c.dynamic.Cluster(path), mapper, nil, "apiresourceschema_cowboys.yaml", testFiles)
	require.NoError(t, err)
}

// createExport creates an APIExport that serves cowboys. mutate changes it before it is created.
// It does not wait for the identity.
func (c clients) createExport(t *testing.T, path logicalcluster.Path, name string, mutate func(*apisv1alpha2.APIExport)) {
	t.Helper()
	export := &apisv1alpha2.APIExport{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: apisv1alpha2.APIExportSpec{
			Resources: []apisv1alpha2.ResourceSchema{{
				Name:    "cowboys",
				Group:   "wildwest.dev",
				Schema:  cowboysSchema,
				Storage: apisv1alpha2.ResourceSchemaStorage{CRD: &apisv1alpha2.ResourceSchemaStorageCRD{}},
			}},
		},
	}
	if mutate != nil {
		mutate(export)
	}
	_, err := c.kcp.Cluster(path).ApisV1alpha2().APIExports().Create(t.Context(), export, metav1.CreateOptions{})
	require.NoError(t, err)
}

// export returns the APIExport once check accepts it.
func (c clients) export(t *testing.T, path logicalcluster.Path, name string, check func(*apisv1alpha2.APIExport) (bool, string)) *apisv1alpha2.APIExport {
	t.Helper()
	var found *apisv1alpha2.APIExport
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		export, err := c.kcp.Cluster(path).ApisV1alpha2().APIExports().Get(t.Context(), name, metav1.GetOptions{})
		if err != nil {
			return false, err.Error()
		}
		found = export
		return check(export)
	}, wait.ForeverTestTimeout, pollInterval)
	return found
}

// never fails the test when the APIExport matches check within the settle time.
func (c clients) never(t *testing.T, path logicalcluster.Path, name string, check func(*apisv1alpha2.APIExport) bool, message string) {
	t.Helper()
	require.Never(t, func() bool {
		export, err := c.kcp.Cluster(path).ApisV1alpha2().APIExports().Get(t.Context(), name, metav1.GetOptions{})
		return err == nil && check(export)
	}, settleTime, pollInterval, message)
}

// update changes the APIExport, retrying on conflicts.
func (c clients) update(t *testing.T, path logicalcluster.Path, name string, mutate func(*apisv1alpha2.APIExport)) {
	t.Helper()
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		export, err := c.kcp.Cluster(path).ApisV1alpha2().APIExports().Get(t.Context(), name, metav1.GetOptions{})
		if err != nil {
			return false, err.Error()
		}
		mutate(export)
		_, err = c.kcp.Cluster(path).ApisV1alpha2().APIExports().Update(t.Context(), export, metav1.UpdateOptions{})
		return err == nil, fmt.Sprintf("updating APIExport: %v", err)
	}, wait.ForeverTestTimeout, pollInterval)
}

// requestRotation sets the rotate annotation to the position of the last event.
func (c clients) requestRotation(t *testing.T, path logicalcluster.Path, name string) {
	t.Helper()
	c.update(t, path, name, func(export *apisv1alpha2.APIExport) {
		if export.Annotations == nil {
			export.Annotations = map[string]string{}
		}
		export.Annotations[identityv1alpha1.RotateAnnotation] = strconv.Itoa(len(logOf(export).Events) - 1)
	})
}

// secret returns the identity secret the controller created for the APIExport name.
func (c clients) secret(t *testing.T, path logicalcluster.Path, name string) *corev1.Secret {
	t.Helper()
	secret, err := c.kube.Cluster(path).CoreV1().Secrets(secretNamespace).Get(t.Context(), name, metav1.GetOptions{})
	require.NoError(t, err)
	return secret
}

// bind binds the APIExport of the provider workspace into the consumer workspace
// and waits until the binding is bound.
func (c clients) bind(t *testing.T, consumer, provider logicalcluster.Path, exportName string) {
	t.Helper()
	c.createBinding(t, consumer, provider, exportName)
	kcptestinghelpers.EventuallyCondition(t, func() (conditions.Getter, error) {
		return c.kcp.Cluster(consumer).ApisV1alpha2().APIBindings().Get(t.Context(), exportName, metav1.GetOptions{})
	}, kcptestinghelpers.Is(apisv1alpha2.InitialBindingCompleted))
}

// createBinding creates an APIBinding named like the APIExport it references.
func (c clients) createBinding(t *testing.T, consumer, provider logicalcluster.Path, exportName string) {
	t.Helper()
	binding := &apisv1alpha2.APIBinding{
		ObjectMeta: metav1.ObjectMeta{Name: exportName},
		Spec: apisv1alpha2.APIBindingSpec{
			Reference: apisv1alpha2.BindingReference{
				Export: &apisv1alpha2.ExportBindingReference{
					Path: provider.String(),
					Name: exportName,
				},
			},
		},
	}
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		_, err := c.kcp.Cluster(consumer).ApisV1alpha2().APIBindings().Create(t.Context(), binding, metav1.CreateOptions{})
		return err == nil, fmt.Sprintf("creating APIBinding: %v", err)
	}, wait.ForeverTestTimeout, pollInterval)
}

// createCowboy creates a cowboy in the default namespace of the workspace.
func (c clients) createCowboy(t *testing.T, path logicalcluster.Path, name string) types.UID {
	t.Helper()
	var uid types.UID
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		cowboy, err := c.wildwest.WildwestV1alpha1().Cluster(path).Cowboys("default").Create(t.Context(), &wildwestv1alpha1.Cowboy{
			ObjectMeta: metav1.ObjectMeta{
				Name:      name,
				Namespace: "default",
			},
		}, metav1.CreateOptions{})
		if err != nil {
			return false, err.Error()
		}
		uid = cowboy.UID
		return true, ""
	}, wait.ForeverTestTimeout, pollInterval)
	return uid
}

// requireCowboy checks that the cowboy is served and still the object that was created.
func (c clients) requireCowboy(t *testing.T, path logicalcluster.Path, name string, uid types.UID) {
	t.Helper()
	cowboy, err := c.wildwest.WildwestV1alpha1().Cluster(path).Cowboys("default").Get(t.Context(), name, metav1.GetOptions{})
	require.NoError(t, err, "the cowboy must stay served")
	require.Equal(t, uid, cowboy.UID)
}

// logOf returns the log in the status of the APIExport.
func logOf(export *apisv1alpha2.APIExport) identity.Log {
	return identity.LogFromStatus(export.Status.Identity)
}

// stateOf verifies the log in the status of the APIExport against no platform log.
func stateOf(t *testing.T, export *apisv1alpha2.APIExport) identity.State {
	t.Helper()
	state, err := identity.Verify(export.Status.IdentityHash, logOf(export), identity.Platform{})
	require.NoError(t, err, "the log in the status must verify")
	return state
}

// identityValid accepts an APIExport that serves its identity.
func identityValid(export *apisv1alpha2.APIExport) (bool, string) {
	if !conditions.IsTrue(export, apisv1alpha2.APIExportIdentityValid) {
		return false, fmt.Sprintf("IdentityValid is not true: %v", conditions.Get(export, apisv1alpha2.APIExportIdentityValid))
	}
	return export.Status.IdentityHash != "", "identity hash is not set"
}

// hasReason accepts an APIExport whose condition is false with the reason.
func hasReason(condition conditionsv1alpha1.ConditionType, reason string) func(*apisv1alpha2.APIExport) (bool, string) {
	return func(export *apisv1alpha2.APIExport) (bool, string) {
		found := conditions.Get(export, condition)
		if found == nil {
			return false, fmt.Sprintf("condition %s is not set", condition)
		}
		ok := found.Status == corev1.ConditionFalse && found.Reason == reason
		return ok, fmt.Sprintf("condition %s is %s with reason %q", condition, found.Status, found.Reason)
	}
}

// hasEvents accepts an APIExport that serves its identity with a log of count events.
func hasEvents(count int) func(*apisv1alpha2.APIExport) (bool, string) {
	return func(export *apisv1alpha2.APIExport) (bool, string) {
		if ok, reason := identityValid(export); !ok {
			return false, reason
		}
		events := len(logOf(export).Events)
		return events == count, fmt.Sprintf("log has %d events, expected %d", events, count)
	}
}

// keyEntries returns the names of the secret entries that hold a private key of the log.
func keyEntries(secret *corev1.Secret) []string {
	var entries []string
	for name := range secret.Data {
		if strings.HasPrefix(name, identity.SecretKeyPrefix) {
			entries = append(entries, name)
		}
	}
	return entries
}
