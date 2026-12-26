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

package routing

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"k8s.io/apiserver/pkg/endpoints/request"

	"github.com/kcp-dev/logicalcluster/v3"
)

// mapIndex is an Index over a fixed set of paths.
type mapIndex map[string]Result

func (index mapIndex) Lookup(path logicalcluster.Path) (Result, bool) {
	result, ok := index[path.String()]
	return result, ok
}

// testIndex knows the workspace root:org as logical cluster abc on shard one,
// and the mounted workspace root:org:mounted.
func testIndex(t *testing.T) mapIndex {
	t.Helper()

	mountURL, err := url.Parse("https://mount.example.io/base")
	require.NoError(t, err)

	org := Result{
		Cluster: "abc",
		Shard:   "one",
		Type:    logicalcluster.NewPath("root:organization"),
	}
	return mapIndex{
		"abc":      org,
		"root:org": org,
		"root:org:mounted": {
			Shard: "one",
			Mount: &Mount{
				URL:           mountURL,
				Workspace:     logicalcluster.NewPath("root:org:mounted"),
				ParentCluster: "abc",
			},
		},
		"root:broken": {
			Cluster: "root:broken",
			Shard:   "one",
		},
	}
}

// routed is what a handler behind the Mux was called with.
type routed struct {
	called  bool
	path    string
	cluster *request.Cluster
	shard   string
	wsType  logicalcluster.Path
	mount   *Mount
}

func record(got *routed) http.Handler {
	return http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		ctx := req.Context()
		*got = routed{
			called:  true,
			path:    req.URL.Path,
			cluster: request.ClusterFrom(ctx),
			shard:   ShardFrom(ctx),
			wsType:  WorkspaceTypeFrom(ctx),
			mount:   MountFrom(ctx),
		}
	})
}

// serve sends a request for url through a Mux with the patterns
// /clusters/{cluster} and /healthz and returns the answer
// and what the handler was called with.
func serve(t *testing.T, opts MuxOptions, url string) (*httptest.ResponseRecorder, routed) {
	t.Helper()

	var got routed
	mux := NewMux(opts)
	mux.Handle("/clusters/{cluster}", record(&got))
	mux.Handle("/healthz", record(&got))

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, url, http.NoBody))
	return rec, got
}

func TestMux_ServeHTTP_WithIndex(t *testing.T) {
	t.Parallel()

	index := testIndex(t)
	org := index["root:org"]

	cases := map[string]struct {
		url      string
		expected routed
	}{
		"logical cluster name": {
			url: "/clusters/abc/apis/v1",
			expected: routed{
				called:  true,
				path:    "/clusters/abc/apis/v1",
				cluster: &request.Cluster{Name: "abc"},
				shard:   org.Shard,
				wsType:  org.Type,
			},
		},
		"workspace path becomes the logical cluster": {
			url: "/clusters/root:org/apis/v1",
			expected: routed{
				called:  true,
				path:    "/clusters/root:org/apis/v1",
				cluster: &request.Cluster{Name: "abc"},
				shard:   org.Shard,
				wsType:  org.Type,
			},
		},
		"nothing below the cluster": {
			url: "/clusters/root:org",
			expected: routed{
				called:  true,
				path:    "/clusters/root:org",
				cluster: &request.Cluster{Name: "abc"},
				shard:   org.Shard,
				wsType:  org.Type,
			},
		},
		"pattern without a cluster": {
			url: "/healthz/ping",
			expected: routed{
				called: true,
				path:   "/healthz/ping",
			},
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			rec, got := serve(t, MuxOptions{Index: index}, cas.url)
			require.Equal(t, http.StatusOK, rec.Code)
			assert.Equal(t, cas.expected, got)
		})
	}
}

func TestMux_ServeHTTP_WithoutIndex(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		url     string
		code    int
		cluster *request.Cluster
	}{
		"logical cluster name": {
			url:     "/clusters/abc/apis/v1",
			code:    http.StatusOK,
			cluster: &request.Cluster{Name: "abc"},
		},
		"system cluster name": {
			url:     "/clusters/system:admin/apis/v1",
			code:    http.StatusOK,
			cluster: &request.Cluster{Name: "system:admin"},
		},
		"workspace path cannot be resolved": {
			url:  "/clusters/root:org/apis/v1",
			code: http.StatusForbidden,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			rec, got := serve(t, MuxOptions{}, cas.url)
			assert.Equal(t, cas.code, rec.Code)
			assert.Equal(t, cas.cluster, got.cluster)
		})
	}
}

func TestMux_ServeHTTP_AllowWildcard(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		opts    MuxOptions
		code    int
		cluster *request.Cluster
	}{
		"rejected by default": {
			opts: MuxOptions{},
			code: http.StatusForbidden,
		},
		"rejected by default with an index": {
			opts: MuxOptions{Index: testIndex(t)},
			code: http.StatusForbidden,
		},
		"allowed": {
			opts:    MuxOptions{AllowWildcard: true},
			code:    http.StatusOK,
			cluster: &request.Cluster{Wildcard: true},
		},
		"allowed with an index, which is not asked": {
			opts: MuxOptions{
				Index:         testIndex(t),
				AllowWildcard: true,
			},
			code:    http.StatusOK,
			cluster: &request.Cluster{Wildcard: true},
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			rec, got := serve(t, cas.opts, "/clusters/*/apis/v1")
			assert.Equal(t, cas.code, rec.Code)
			assert.Equal(t, cas.cluster, got.cluster)
		})
	}
}

func TestMux_ServeHTTP_AllowMounts(t *testing.T) {
	t.Parallel()

	index := testIndex(t)

	cases := map[string]struct {
		allow    bool
		code     int
		expected routed
	}{
		"rejected by default": {
			allow: false,
			code:  http.StatusForbidden,
		},
		"allowed: the handler gets a mount and no cluster": {
			allow: true,
			code:  http.StatusOK,
			expected: routed{
				called: true,
				path:   "/clusters/root:org:mounted/apis/v1",
				shard:  "one",
				mount:  index["root:org:mounted"].Mount,
			},
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			opts := MuxOptions{
				Index:       index,
				AllowMounts: cas.allow,
			}
			rec, got := serve(t, opts, "/clusters/root:org:mounted/apis/v1")
			assert.Equal(t, cas.code, rec.Code)
			assert.Equal(t, cas.expected, got)
		})
	}
}

func TestMux_ServeHTTP_StripPrefix(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		url  string
		path string
	}{
		"path below the cluster": {
			url:  "/clusters/abc/apis/v1",
			path: "/apis/v1",
		},
		"nothing below the cluster": {
			url:  "/clusters/abc",
			path: "/",
		},
		"trailing slash": {
			url:  "/clusters/abc/",
			path: "/",
		},
		"a second cluster prefix is left alone": {
			url:  "/clusters/abc/clusters/def/apis",
			path: "/clusters/def/apis",
		},
		"pattern without a cluster": {
			url:  "/healthz/ping",
			path: "/ping",
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			rec, got := serve(t, MuxOptions{StripPrefix: true}, cas.url)
			require.Equal(t, http.StatusOK, rec.Code)
			assert.Equal(t, cas.path, got.path)
		})
	}
}

// Every rejection must be the same answer, so that a caller learns nothing
// about which clusters exist or how they are laid out.
func TestMux_ServeHTTP_Rejects(t *testing.T) {
	t.Parallel()

	opts := MuxOptions{Index: testIndex(t)}

	reference, _ := serve(t, opts, "/clusters/unknown/apis/v1")
	require.Equal(t, http.StatusForbidden, reference.Code)

	cases := map[string]string{
		"unknown workspace path":            "/clusters/root:unknown/apis/v1",
		"unknown child of a known cluster":  "/clusters/abc:unknown/apis/v1",
		"parent of a known cluster":         "/clusters/abc:../apis/v1",
		"parent of a known workspace":       "/clusters/root:org:../apis/v1",
		"invalid characters":                "/clusters/Bad!/apis/v1",
		"wildcard":                          "/clusters/*/apis/v1",
		"mounted workspace":                 "/clusters/root:org:mounted/apis/v1",
		"index hands out a path as cluster": "/clusters/root:broken/apis/v1",

		"no pattern matches":          "/apis/v1",
		"root":                        "/",
		"cluster prefix alone":        "/clusters",
		"cluster prefix, no segment":  "/clusters/",
		"pattern is not a path start": "/other/clusters/abc/apis/v1",

		"empty element":                 "/clusters//abc/apis/v1",
		"self element":                  "/clusters/abc/./apis/v1",
		"parent element":                "/clusters/abc/../root:org/apis/v1",
		"escaped self element":          "/clusters/abc/%2e/apis/v1",
		"escaped parent element":        "/clusters/abc/%2e%2e/root:org/apis/v1",
		"escaped parent as the cluster": "/clusters/%2e%2e/apis/v1",
		"escaped slash in the cluster":  "/clusters/root%2Forg/apis/v1",
		"escaped slash below":           "/clusters/abc/a%2Fb",
		"escaped slash, no cluster":     "/healthz%2Fping",
	}

	for title, url := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			rec, got := serve(t, opts, url)
			require.Equal(t, http.StatusForbidden, rec.Code)
			assert.False(t, got.called, "a rejected request must not reach a handler")
			assert.Equal(t, reference.Body.String(), rec.Body.String(), "every rejection must give the same answer")
			assert.Equal(t, reference.Header(), rec.Header(), "every rejection must give the same answer")
		})
	}
}

// A pattern must serve its own path and every path below it, and nothing else.
func TestMux_Handle(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		pattern string
		url     string
		served  bool
	}{
		"the path of the pattern": {
			pattern: "/services/admin",
			url:     "/services/admin",
			served:  true,
		},
		"a path below the pattern": {
			pattern: "/services/admin",
			url:     "/services/admin/apis/v1",
			served:  true,
		},
		"a path that only starts like the pattern": {
			pattern: "/services/admin",
			url:     "/services/administrator",
			served:  false,
		},
		"pattern with a trailing slash, path without": {
			pattern: "/services/admin/",
			url:     "/services/admin",
			served:  true,
		},
		"pattern with a trailing slash, path below": {
			pattern: "/services/admin/",
			url:     "/services/admin/apis/v1",
			served:  true,
		},
		"root pattern, root path": {
			pattern: "/",
			url:     "/",
			served:  true,
		},
		"root pattern, any path": {
			pattern: "/",
			url:     "/services/admin/apis/v1",
			served:  true,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			var got routed
			mux := NewMux(MuxOptions{})
			mux.Handle(cas.pattern, record(&got))

			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, cas.url, http.NoBody))

			assert.Equal(t, cas.served, got.called)
		})
	}
}

// http.ServeMux reads a pattern without a leading slash as a host or a method
// and would never match a request with it.
func TestMux_Handle_PanicsWithoutLeadingSlash(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"no leading slash": "services/admin",
		"method":           "GET /services/admin",
		"host":             "example.io/services/admin",
	}

	for title, pattern := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			mux := NewMux(MuxOptions{})
			require.Panics(t, func() {
				mux.Handle(pattern, http.NotFoundHandler())
			})
		})
	}
}
