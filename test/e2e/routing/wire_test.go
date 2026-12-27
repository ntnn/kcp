/*
Copyright 2025 The kcp Authors.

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

package routing

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	kcpkubernetesclientset "github.com/kcp-dev/client-go/kubernetes"
	"github.com/kcp-dev/sdk/apis/core"
	kcptesting "github.com/kcp-dev/sdk/testing"
	kcptestingserver "github.com/kcp-dev/sdk/testing/server"
	"github.com/kcp-dev/virtual-workspace-framework/pkg/hops"

	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// get sends a GET for path as it is written, without following a redirect,
// and returns the status and the body of the answer.
func get(t *testing.T, cfg *rest.Config, path string) (int, string) {
	t.Helper()
	return getWith(t, cfg, path, nil)
}

// getWith is get with request headers.
func getWith(t *testing.T, cfg *rest.Config, path string, header http.Header) (int, string) {
	t.Helper()

	transport, err := rest.TransportFor(cfg)
	require.NoError(t, err)
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, cfg.Host+path, http.NoBody)
	require.NoError(t, err)
	for name, values := range header {
		req.Header[name] = values
	}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(body)
}

// Every server that routes by cluster must answer a cluster segment it
// does not take the same way, regardless of why it does not accept the
// cluster segment.
func TestClusterSegmentsOnTheWire(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	server := kcptesting.SharedKcpServer(t)
	_, workspace := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path())
	_, otherWorkspace := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path())
	name, other := workspace.Spec.Cluster, otherWorkspace.Spec.Cluster

	// A caller that is nobody in particular: it has no access to any workspace.
	const user = "routing-wire-user"

	type target struct {
		cfg *rest.Config
		// prefix is the path in front of the cluster segment.
		prefix string
		// reference is a request the server rejects for a cluster that does not exist.
		reference string
	}
	targets := map[string]target{
		// The front-proxy of a sharded setup, else the shard.
		"server": {
			cfg:       server.ClientCAUserConfig(t, server.BaseConfig(t), user),
			prefix:    "/clusters",
			reference: "/clusters/doesnotexist/api/v1/namespaces",
		},
		"virtual workspaces": {
			cfg:       framework.ShardVirtualWorkspaceConfig(t, server.RootShardSystemMasterBaseConfig(t)),
			prefix:    "/services/initializingworkspaces/someinitializer/clusters",
			reference: "/services/doesnotexist",
		},
	}
	targets["cache server"] = target{
		cfg:       cacheServerConfig(t, server),
		prefix:    "/services/cache/shards/someshard/clusters",
		reference: "/services/cache/doesnotexist",
	}
	for _, shard := range server.ShardNames() {
		targets["shard "+shard] = target{
			cfg:       server.ClientCAUserConfig(t, server.ShardSystemMasterBaseConfig(t, shard), user),
			prefix:    "/clusters",
			reference: "/clusters/doesnotexist/api/v1/namespaces",
		}
	}

	paths := map[string]string{
		"escaped slash in the segment":      "/root%2Forg/api/v1/namespaces",
		"parent of a cluster":               "/" + name + ":../api/v1/namespaces",
		"self of a cluster":                 "/" + name + ":./api/v1/namespaces",
		"empty element before the cluster":  "//" + name + "/api/v1/namespaces",
		"parent element to another cluster": "/" + name + "/../" + other + "/api/v1/namespaces",
		"escaped parent element":            "/" + name + "/%2e%2e/" + other + "/api/v1/namespaces",
		"malformed segment":                 "/Bad!/api/v1/namespaces",
		"no segment":                        "",
		"no segment, trailing slash":        "/",
	}

	for targetName, target := range targets {
		t.Run(targetName, func(t *testing.T) {
			t.Parallel()

			referenceCode, referenceBody := get(t, target.cfg, target.reference)
			require.Equal(t, http.StatusForbidden, referenceCode, "body: %s", referenceBody)

			for title, path := range paths {
				t.Run(title, func(t *testing.T) {
					t.Parallel()

					code, body := get(t, target.cfg, target.prefix+path)
					require.Equal(t, http.StatusForbidden, code, "body: %s", body)
					require.Equal(t, referenceBody, body, "every rejection must give the same answer")
				})
			}
		})
	}
}

// A caller must not be able to tell a workspace it may not use from one that does not exist.
func TestWorkspaceWithoutAccessAnswersLikeAMissingOne(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	server := kcptesting.SharedKcpServer(t)
	_, workspace := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path())
	existing := "/clusters/" + workspace.Spec.Cluster + "/api/v1/namespaces"
	const missing = "/clusters/doesnotexist/api/v1/namespaces"

	// The workspace is there: the admin can list its namespaces.
	code, body := get(t, server.BaseConfig(t), existing)
	require.Equal(t, http.StatusOK, code, "body: %s", body)

	// A caller that is nobody in particular: it has no access to any workspace.
	const user = "routing-wire-user"
	targets := map[string]*rest.Config{
		// The front-proxy of a sharded setup, else the shard.
		"server": server.ClientCAUserConfig(t, server.BaseConfig(t), user),
	}
	for _, shard := range server.ShardNames() {
		targets["shard "+shard] = server.ClientCAUserConfig(t, server.ShardSystemMasterBaseConfig(t, shard), user)
	}

	for targetName, cfg := range targets {
		t.Run(targetName, func(t *testing.T) {
			t.Parallel()

			missingCode, missingBody := get(t, cfg, missing)
			require.Equal(t, http.StatusForbidden, missingCode, "body: %s", missingBody)

			existingCode, existingBody := get(t, cfg, existing)
			require.Equal(t, http.StatusForbidden, existingCode, "body: %s", existingBody)
			require.Equal(t, missingBody, existingBody)
		})
	}
}

// The count of the forwarders a request went through is a header, and a client can set it.
// What a server answers when the count is too high must not tell a workspace that exists from one that does not.
func TestHopCountDoesNotTellWhetherAWorkspaceExists(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	server := kcptesting.SharedKcpServer(t)
	_, workspace := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path())
	existing := "/clusters/" + workspace.Spec.Cluster + "/api/v1/namespaces"
	const missing = "/clusters/doesnotexist/api/v1/namespaces"

	// A caller that is nobody in particular: it has no access to any workspace.
	const user = "routing-wire-user"
	targets := map[string]*rest.Config{
		// The front-proxy of a sharded setup, else the shard.
		"server": server.ClientCAUserConfig(t, server.BaseConfig(t), user),
	}
	for _, shard := range server.ShardNames() {
		targets["shard "+shard] = server.ClientCAUserConfig(t, server.ShardSystemMasterBaseConfig(t, shard), user)
	}

	counts := map[string]string{
		"at the limit":        strconv.Itoa(hops.Max),
		"one below the limit": strconv.Itoa(hops.Max - 1),
		"far above the limit": "100",
		"not a number":        "lots",
		"empty":               "",
	}

	for targetName, cfg := range targets {
		for title, count := range counts {
			t.Run(targetName+"/"+title, func(t *testing.T) {
				t.Parallel()

				header := http.Header{hops.Header: {count}}
				missingCode, missingBody := getWith(t, cfg, missing, header)
				existingCode, existingBody := getWith(t, cfg, existing, header)

				require.Equal(t, missingCode, existingCode)
				require.Equal(t, missingBody, existingBody)
			})
		}
	}
}

// cacheServerConfig returns the config of the cache server: a server of its
// own next to a sharded setup, else the shard, which serves it in-process.
func cacheServerConfig(t *testing.T, server kcptestingserver.RunningServer) *rest.Config {
	t.Helper()

	// The sharded test server writes it next to the directory of the admin kubeconfig.
	kubeconfig := filepath.Join(filepath.Dir(filepath.Dir(server.KubeconfigPath())), ".kcp-cache", "cache.kubeconfig")
	if _, err := os.Stat(kubeconfig); err != nil {
		return server.RootShardSystemMasterBaseConfig(t)
	}
	cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	require.NoError(t, err)
	return cfg
}

// A request for a cluster must never be answered by a virtual workspace or the cache server.
// The front-proxy routed it as a request for that cluster, and whatever sits behind would take it for something else.
func TestServicesBelowAClusterAreNotServed(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	server := kcptesting.SharedKcpServer(t)
	_, workspace := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path())
	name := workspace.Spec.Cluster

	// The admin may read the Admin workspace, so nothing but the routing is in the way.
	const shards = "/services/admin/apis/core.kcp.io/v1alpha1/shards"
	code, body := get(t, server.BaseConfig(t), shards)
	require.Equal(t, http.StatusOK, code, "body: %s", body)
	require.Contains(t, body, "ShardList")

	targets := map[string]*rest.Config{
		// The front-proxy of a sharded setup, else the shard.
		"server": server.BaseConfig(t),
	}
	for _, shard := range server.ShardNames() {
		targets["shard "+shard] = server.ShardSystemMasterBaseConfig(t, shard)
	}

	paths := map[string]string{
		"virtual workspace below a cluster":                "/clusters/" + name + shards,
		"virtual workspace below a cluster and an element": "/clusters/" + name + "/something" + shards,
		"virtual workspace below a cluster named twice":    "/clusters/" + name + "/clusters/" + name + shards,
		"virtual workspace below the cluster wildcard":     "/clusters/*" + shards,
		"cache server below a cluster":                     "/clusters/" + name + "/services/cache/shards/root/clusters/root/apis/core.kcp.io/v1alpha1/shards",
		"virtual workspace below a virtual workspace":      "/services/admin/clusters/" + name + shards,
	}

	for targetName, cfg := range targets {
		for title, path := range paths {
			t.Run(targetName+"/"+title, func(t *testing.T) {
				t.Parallel()

				code, body := get(t, cfg, path)
				require.NotEqual(t, http.StatusOK, code, "body: %s", body)
				require.NotContains(t, body, "ShardList", "the Admin workspace must not answer")
			})
		}
	}
}

// A second /clusters/ in the path is part of the request for the first
// cluster, not a way into another one.
func TestSecondClusterPrefixIsNotRoutedOn(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	server := kcptesting.SharedKcpServer(t)
	_, workspace := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path())
	_, otherWorkspace := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path())

	// The admin may list namespaces in both workspaces.
	cfg := server.BaseConfig(t)
	code, _ := get(t, cfg, "/clusters/"+otherWorkspace.Spec.Cluster+"/api/v1/namespaces")
	require.Equal(t, http.StatusOK, code)

	code, body := get(t, cfg, "/clusters/"+workspace.Spec.Cluster+"/clusters/"+otherWorkspace.Spec.Cluster+"/api/v1/namespaces")
	require.NotEqual(t, http.StatusOK, code, "the namespaces of the other workspace must not be served, body: %s", body)
}

// connectionHeader names headers in the Connection header of every request,
// which makes a proxy delete them.
type connectionHeader struct {
	delegate http.RoundTripper
	names    string
}

func (c connectionHeader) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("Connection", c.names)
	return c.delegate.RoundTrip(req)
}

// A client must not be able to strip the identity a forwarder vouches for by naming its headers in Connection.
// The server behind it would then see the forwarder, or a caller without its groups and scopes.
func TestConnectionHeaderDoesNotStripIdentity(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	server := kcptesting.SharedKcpServer(t)
	path, _ := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path())

	review := func(cfg *rest.Config) authenticationv1.UserInfo {
		client, err := kcpkubernetesclientset.NewForConfig(cfg)
		require.NoError(t, err)
		got, err := client.Cluster(path).AuthenticationV1().SelfSubjectReviews().Create(t.Context(), &authenticationv1.SelfSubjectReview{}, metav1.CreateOptions{})
		require.NoError(t, err)
		return got.Status.UserInfo
	}

	// HTTP/2 has no Connection header.
	cfg := rest.CopyConfig(server.BaseConfig(t))
	cfg.NextProtos = []string{"http/1.1"}
	expected := review(cfg)
	require.NotEmpty(t, expected.Username)

	stripping := rest.CopyConfig(cfg)
	stripping.Wrap(func(rt http.RoundTripper) http.RoundTripper {
		return connectionHeader{
			delegate: rt,
			names:    "X-Remote-User, X-Remote-Group, X-Remote-Extra-Authentication.kcp.io%2fscopes, X-Remote-Extra-Authorization.kcp.io%2fwarrant",
		}
	})
	require.Equal(t, expected, review(stripping))
}
