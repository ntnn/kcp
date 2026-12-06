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

package mapping

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// named returns a route whose handler answers with its name.
func named(path, name string) Route {
	return Route{
		Mapping: Mapping{Path: path},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			w.Header().Set("X-Route", name)
			w.Header().Set("X-Resolved", req.Header.Get("X-Resolved"))
		}),
	}
}

// markResolved stands in for the cluster resolution.
func markResolved(_ Mapping, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		req.Header.Set("X-Resolved", req.PathValue("cluster"))
		next.ServeHTTP(w, req)
	})
}

func TestNewMux(t *testing.T) {
	t.Parallel()

	routes := []Route{
		named("/clusters/", "shards"),
		named("/services/admin", "admin"),
		named("/services/example/clusters/{cluster}", "example"),
		named("/e2e/clusters/{cluster}/", "e2e"),
	}

	type result struct {
		code     int
		route    string
		resolved string
	}

	cases := map[string]struct {
		routes   []Route
		url      string
		expected result
	}{
		"shards":                   {routes, "/clusters/root:org/apis/v1", result{http.StatusOK, "shards", "root:org"}},
		"shards, no trail":         {routes, "/clusters/root:org", result{http.StatusOK, "shards", "root:org"}},
		"shards without a cluster": {routes, "/clusters/", result{code: http.StatusForbidden}},
		"bare shards prefix":       {routes, "/clusters", result{code: http.StatusForbidden}},
		"plain mapping":            {routes, "/services/admin/apis", result{http.StatusOK, "admin", ""}},
		"plain mapping, exact":     {routes, "/services/admin", result{http.StatusOK, "admin", ""}},
		"plain mapping gets no cluster from its trail": {routes, "/services/admin/clusters/root:org/apis", result{http.StatusOK, "admin", ""}},
		"declared cluster":            {routes, "/services/example/clusters/abc/apis", result{http.StatusOK, "example", "abc"}},
		"declared cluster, trailing":  {routes, "/e2e/clusters/abc/apis", result{http.StatusOK, "e2e", "abc"}},
		"declared cluster is missing": {routes, "/services/example/clusters", result{code: http.StatusForbidden}},
		"prefix of a mapping":         {routes, "/services", result{code: http.StatusForbidden}},
		"sibling of a mapping":        {routes, "/services/adminx", result{code: http.StatusForbidden}},
		"unmapped":                    {routes, "/apis", result{code: http.StatusForbidden}},
		"root":                        {routes, "/", result{code: http.StatusForbidden}},
		"non-canonical":               {routes, "/services//admin", result{code: http.StatusForbidden}},
		"parent element":              {routes, "/services/admin/../../clusters/abc", result{code: http.StatusForbidden}},
		"root mapping takes the rest": {append([]Route{named("/", "default")}, routes...), "/apis", result{http.StatusOK, "default", ""}},
		"root mapping, mapped path":   {append([]Route{named("/", "default")}, routes...), "/services/admin/apis", result{http.StatusOK, "admin", ""}},
		"root mapping, non-canonical": {append([]Route{named("/", "default")}, routes...), "/apis//v1", result{code: http.StatusForbidden}},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			mux, err := NewMux(MuxOptions{Routes: cas.routes, Resolve: markResolved})
			require.NoError(t, err)

			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, cas.url, http.NoBody))

			got := result{
				code:     rec.Code,
				route:    rec.Header().Get("X-Route"),
				resolved: rec.Header().Get("X-Resolved"),
			}
			assert.Equal(t, cas.expected, got)
		})
	}
}

func TestNewMux_invalid(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		opts    MuxOptions
		wantErr string
	}{
		"no handler": {
			opts:    MuxOptions{Routes: []Route{{Mapping: Mapping{Path: "/a"}}}},
			wantErr: "has no handler",
		},
		"cluster route without resolution": {
			opts:    MuxOptions{Routes: []Route{named("/clusters/", "shards")}},
			wantErr: "nothing to resolve it",
		},
		"same path twice": {
			opts:    MuxOptions{Routes: []Route{named("/a", "one"), named("/a/", "two")}},
			wantErr: "routing path",
		},
		"conflicting cluster positions": {
			opts:    MuxOptions{Routes: []Route{named("/a/{cluster}", "one"), named("/{cluster}/b", "two")}, Resolve: markResolved},
			wantErr: "routing path",
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			mux, err := NewMux(cas.opts)
			require.ErrorContains(t, err, cas.wantErr)
			assert.Nil(t, mux)
		})
	}
}
