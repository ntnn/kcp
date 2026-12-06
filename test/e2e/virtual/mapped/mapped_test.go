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

package mapped

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/rest"

	"github.com/kcp-dev/sdk/apis/core"
	kcpclientset "github.com/kcp-dev/sdk/client/clientset/versioned/cluster"
	kcptesting "github.com/kcp-dev/sdk/testing"

	"github.com/kcp-dev/kcp/cmd/test-server/helpers"
	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// received is what the mapped backend saw of the last request.
type received struct {
	lock   sync.Mutex
	path   string
	header http.Header
}

func (r *received) set(req *http.Request) {
	r.lock.Lock()
	defer r.lock.Unlock()
	r.path = req.URL.RequestURI()
	r.header = req.Header.Clone()
}

func (r *received) get() (string, http.Header) {
	r.lock.Lock()
	defer r.lock.Unlock()
	return r.path, r.header
}

// TestMappedVirtualWorkspace exercises the mapping the test servers configure
// for the virtual workspaces server: requests below the mapped path reach the
// backend with the authenticated caller in the identity headers, and nothing a
// client sent to claim an identity.
func TestMappedVirtualWorkspace(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	server := kcptesting.SharedKcpServer(t)

	dir := filepath.Dir(server.KubeconfigPath())
	certFile := filepath.Join(dir, helpers.MappedBackendCertFile)
	keyFile := filepath.Join(dir, helpers.MappedBackendKeyFile)
	if _, err := os.Stat(certFile); err != nil {
		t.Skipf("the server has no mapping for the virtual workspaces server: %v", err)
	}

	got := &received{}
	backend := &http.Server{
		Addr:              helpers.MappedBackendAddress,
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
			got.set(req)
		}),
		BaseContext: func(net.Listener) context.Context {
			return t.Context()
		},
	}
	go func() {
		if err := backend.ListenAndServeTLS(certFile, keyFile); err != nil && err != http.ErrServerClosed {
			t.Logf("mapped backend: %v", err)
		}
	}()
	t.Cleanup(func() {
		_ = backend.Close()
	})

	cfg := server.BaseConfig(t)
	kcpClusterClient, err := kcpclientset.NewForConfig(cfg)
	require.NoError(t, err)

	shards, err := kcpClusterClient.Cluster(core.RootCluster.Path()).CoreV1alpha1().Shards().List(t.Context(), metav1.ListOptions{})
	require.NoError(t, err)
	require.NotEmpty(t, shards.Items)
	vwURL := strings.TrimSuffix(shards.Items[0].Spec.VirtualWorkspaceURL, "/")
	t.Logf("Using the virtual workspaces server of shard %q at %s", shards.Items[0].Name, vwURL)

	transport, err := rest.TransportFor(cfg)
	require.NoError(t, err)
	client := &http.Client{Transport: transport}

	// request returns the status code the virtual workspaces server answers with.
	request := func(t *testing.T, path string, header http.Header) int {
		t.Helper()

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, vwURL+path, http.NoBody)
		require.NoError(t, err)
		for key, values := range header {
			req.Header[key] = values
		}
		resp, err := client.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		return resp.StatusCode
	}

	mapped := strings.Replace(helpers.MappedBackendPath, "{cluster}", "root", 1)

	t.Log("A request below the mapped path reaches the backend as the authenticated caller")
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		code := request(t, mapped+"/api/v1/namespaces?limit=5", http.Header{
			"X-Remote-User":  {"spoofed"},
			"X-Remote-Group": {"system:masters"},
		})
		require.Equal(c, http.StatusOK, code)

		path, header := got.get()
		require.Equal(c, mapped+"/api/v1/namespaces?limit=5", path, "the backend gets the path the client asked for")
		require.NotEmpty(c, header.Get("X-Remote-User"))
		require.NotEqual(c, "spoofed", header.Get("X-Remote-User"), "an identity the client claims must not reach the backend")
		require.NotContains(c, header.Values("X-Remote-Group"), "system:masters")
		require.Empty(c, header.Get("Authorization"), "the caller's credentials must not reach the backend")
	}, wait.ForeverTestTimeout, 500*time.Millisecond)

	rejected := map[string]struct {
		path   string
		header http.Header
	}{
		"a workspace path is not a cluster": {strings.Replace(helpers.MappedBackendPath, "{cluster}", "root:org", 1) + "/api", nil},
		"a malformed cluster":               {strings.Replace(helpers.MappedBackendPath, "{cluster}", "Bad!", 1) + "/api", nil},
		"an unmapped path":                  {"/services/e2e-unmapped/api", nil},
	}
	for title, cas := range rejected {
		t.Logf("Rejected: %s", title)
		before, _ := got.get()
		code := request(t, cas.path, cas.header)
		require.Equal(t, http.StatusForbidden, code, title)
		after, _ := got.get()
		require.Equal(t, before, after, "a rejected request must not reach the backend: %s", title)
	}
}
