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

package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/endpoints/request"

	"github.com/kcp-dev/logicalcluster/v3"
	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	tenancyv1alpha1 "github.com/kcp-dev/sdk/apis/tenancy/v1alpha1"

	"github.com/kcp-dev/kcp/pkg/index"
	"github.com/kcp-dev/kcp/pkg/routing/resolve"
)

// TestWithLocalProxy_UnresolvablePathIsRejected is a regression test for an
// etcd-corruption bug where WithLocalProxy's fallback for an unresolvable
// multi-segment cluster path ("root:internal-cluster") used to stuff the raw
// path string into request.Cluster.Name and forward the request. The storage
// key builder (NoNamespaceKeyRootFunc) then concatenated the path verbatim
// into the etcd key, producing orphaned rows under e.g.
// /registry/<group>/<resource>/customresources/root:internal-cluster/...
// that are invisible to the normal read path but still consume etcd space.
//
// The fix rejects such requests before they ever reach the downstream handler
// chain, with the 403 every cluster a caller may not reach is answered with.
func TestWithLocalProxy_UnresolvablePathIsRejected(t *testing.T) {
	t.Parallel()
	called := false
	downstream := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		called = true
		// If we ever get here, verify at least that the poisoned cluster.Name
		// did not make it onto the context.
		if cluster := request.ClusterFrom(req.Context()); cluster != nil {
			if got := cluster.Name.String(); got == "root:internal-cluster" {
				t.Errorf("downstream received poisoned cluster.Name=%q (the bug is back)", got)
			}
		}
		w.WriteHeader(http.StatusOK)
	})

	// An empty index: any path lookup returns found=false, which is exactly
	// the race condition (cold informer / wrong shard / deleted workspace)
	// that the original bug exploited.
	emptyIndex := index.New(nil)

	h, err := WithLocalProxy(downstream, "test-shard", emptyIndex)
	require.NoError(t, err)

	req := httptest.NewRequestWithContext(t.Context(),
		http.MethodGet,
		"/clusters/root:internal-cluster/apis/networking.dev/v1/namespaces/proj-x/ipallocations/foo",
		http.NoBody)
	rr := httptest.NewRecorder()

	h.ServeHTTP(rr, req)

	require.Equal(t, http.StatusForbidden, rr.Code,
		"expected 403 for unresolvable workspace path, got %d; body=%s", rr.Code, rr.Body.String())
	require.False(t, called,
		"downstream handler must NOT be invoked for an unresolvable workspace path; the request must be rejected before it can reach storage")
}

// TestWithLocalProxy_BareNameIsForwarded makes sure the happy path is
// unchanged: a single-segment cluster name (a hash) is forwarded through to
// the downstream handler with cluster.Name set to that name.
func TestWithLocalProxy_BareNameIsForwarded(t *testing.T) {
	t.Parallel()
	var gotName string
	downstream := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if cluster := request.ClusterFrom(req.Context()); cluster != nil {
			gotName = cluster.Name.String()
		}
		w.WriteHeader(http.StatusOK)
	})

	h, err := WithLocalProxy(downstream, "test-shard", index.New(nil))
	require.NoError(t, err)

	req := httptest.NewRequestWithContext(t.Context(),
		http.MethodGet,
		"/clusters/25t3xbr5iceb0155/apis/networking.dev/v1/namespaces/proj-x/ipallocations/foo",
		http.NoBody)
	rr := httptest.NewRecorder()

	h.ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code, "bare cluster name must be forwarded, got %d", rr.Code)
	require.Equal(t, "25t3xbr5iceb0155", gotName, "downstream must see the bare cluster name on context")
}

func TestWithLocalProxy_Routes(t *testing.T) {
	t.Parallel()

	idx := index.New(nil)
	idx.UpsertShard("test-shard", "https://test-shard.example")
	idx.UpsertShard("other-shard", "https://other-shard.example")
	idx.UpsertLogicalCluster("test-shard", &corev1alpha1.LogicalCluster{
		ObjectMeta: metav1.ObjectMeta{Name: corev1alpha1.LogicalClusterName, Annotations: map[string]string{logicalcluster.AnnotationKey: "root"}},
	})
	idx.UpsertWorkspace("test-shard", &tenancyv1alpha1.Workspace{
		ObjectMeta: metav1.ObjectMeta{Name: "org", Annotations: map[string]string{logicalcluster.AnnotationKey: "root"}},
		Spec:       tenancyv1alpha1.WorkspaceSpec{Cluster: "abc"},
		Status:     tenancyv1alpha1.WorkspaceStatus{Phase: corev1alpha1.LogicalClusterPhaseReady},
	})
	idx.UpsertLogicalCluster("test-shard", &corev1alpha1.LogicalCluster{
		ObjectMeta: metav1.ObjectMeta{Name: corev1alpha1.LogicalClusterName, Annotations: map[string]string{logicalcluster.AnnotationKey: "abc"}},
	})
	idx.UpsertLogicalCluster("other-shard", &corev1alpha1.LogicalCluster{
		ObjectMeta: metav1.ObjectMeta{Name: corev1alpha1.LogicalClusterName, Annotations: map[string]string{logicalcluster.AnnotationKey: "elsewhere"}},
	})

	type result struct {
		code    int
		path    string
		cluster *request.Cluster
		shard   string
	}

	cases := map[string]struct {
		url      string
		expected result
	}{
		"path":                {"/clusters/root:org/api/v1/secrets", result{http.StatusOK, "/api/v1/secrets", &request.Cluster{Name: "abc"}, "test-shard"}},
		"name":                {"/clusters/abc/api/v1/secrets", result{http.StatusOK, "/api/v1/secrets", &request.Cluster{Name: "abc"}, "test-shard"}},
		"no trail":            {"/clusters/abc", result{http.StatusOK, "/", &request.Cluster{Name: "abc"}, "test-shard"}},
		"wildcard":            {"/clusters/*/api/v1/secrets", result{http.StatusOK, "/api/v1/secrets", &request.Cluster{Wildcard: true}, ""}},
		"unknown name passes": {"/clusters/notyet/api/v1/secrets", result{http.StatusOK, "/api/v1/secrets", &request.Cluster{Name: "notyet"}, ""}},
		"system name passes":  {"/clusters/system:admin/api/v1/secrets", result{http.StatusOK, "/api/v1/secrets", &request.Cluster{Name: "system:admin"}, ""}},
		"unknown path":        {"/clusters/root:nope/api/v1/secrets", result{code: http.StatusForbidden}},
		"name on other shard": {"/clusters/elsewhere/api/v1/secrets", result{code: http.StatusForbidden}},
		"malformed":           {"/clusters/Bad!/api/v1/secrets", result{code: http.StatusForbidden}},
		"missing cluster":     {"/clusters/", result{code: http.StatusForbidden}},
		"health":              {"/readyz", result{code: http.StatusOK, path: "/readyz"}},
		"single health check": {"/livez/etcd", result{code: http.StatusOK, path: "/livez/etcd"}},
		"metrics":             {"/metrics", result{code: http.StatusOK, path: "/metrics"}},
		"version":             {"/version", result{code: http.StatusOK, path: "/version"}},
		"mounted server":      {"/services/apiexport/root/export/clusters/abc/api", result{code: http.StatusOK, path: "/services/apiexport/root/export/clusters/abc/api"}},
		"api without cluster": {"/api/v1/secrets", result{code: http.StatusForbidden}},
		"root":                {"/", result{code: http.StatusForbidden}},
		"sibling of unscoped": {"/versions", result{code: http.StatusForbidden}},
		"non-canonical":       {"/clusters/abc//api", result{code: http.StatusForbidden}},
		"escape to a cluster": {"/services/../clusters/abc/api", result{code: http.StatusForbidden}},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			var got result
			h, err := WithLocalProxy(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
				got.path = req.URL.Path
				got.cluster = request.ClusterFrom(req.Context())
				got.shard = resolve.ShardNameFrom(req.Context())
			}), "test-shard", idx)
			require.NoError(t, err)

			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, httptest.NewRequestWithContext(t.Context(), http.MethodGet, cas.url, http.NoBody))
			got.code = rr.Code

			assert.Equal(t, cas.expected, got)
		})
	}
}
