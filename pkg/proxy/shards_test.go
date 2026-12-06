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

package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"k8s.io/apiserver/pkg/endpoints/request"

	"github.com/kcp-dev/logicalcluster/v3"

	"github.com/kcp-dev/kcp/pkg/index"
	"github.com/kcp-dev/kcp/pkg/index/indextest"
	"github.com/kcp-dev/kcp/pkg/routing/resolve"
)

// shardRoute returns the shards route as the front-proxy wires it.
func shardRoute(t *testing.T, idx resolve.Index, shards shardRouteIndex, next http.Handler) http.Handler {
	t.Helper()

	resolver, err := resolve.New(resolve.Options{Index: idx})
	require.NoError(t, err)

	handler := resolver.Handler(withShardRoute(next, shards))
	mux := http.NewServeMux()
	mux.Handle("/clusters/{cluster}", handler)
	mux.Handle("/clusters/{cluster}/{trail...}", handler)
	return mux
}

func TestWithShardRoute_migration(t *testing.T) {
	t.Parallel()

	const cluster = "abcdef"

	cases := map[string]struct {
		recentlyMigrated bool
		verb             string
		watch            bool
		resourceVersion  string
		wantStatus       int
		wantRegistered   bool
	}{
		"migrated, watch with stale resourceVersion is told to relist": {
			recentlyMigrated: true,
			verb:             "watch",
			watch:            true,
			resourceVersion:  "8326",
			wantStatus:       http.StatusGone,
		},
		"migrated, list with stale resourceVersion is forwarded": {
			recentlyMigrated: true,
			verb:             "list",
			resourceVersion:  "8326",
			wantStatus:       http.StatusOK,
		},
		"migrated, watch without resourceVersion is forwarded": {
			recentlyMigrated: true,
			verb:             "watch",
			watch:            true,
			wantStatus:       http.StatusOK,
			wantRegistered:   true,
		},
		"migrated, list with resourceVersion 0 is forwarded": {
			recentlyMigrated: true,
			verb:             "list",
			resourceVersion:  "0",
			wantStatus:       http.StatusOK,
		},
		"migrated, get with resourceVersion is forwarded": {
			recentlyMigrated: true,
			verb:             "get",
			resourceVersion:  "8326",
			wantStatus:       http.StatusOK,
		},
		"not migrated, watch with resourceVersion is forwarded": {
			verb:            "watch",
			watch:           true,
			resourceVersion: "8326",
			wantStatus:      http.StatusOK,
			wantRegistered:  true,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			fake := &indextest.Index{
				Clusters:                 map[logicalcluster.Name]string{cluster: "shard-1"},
				Shards:                   map[string]string{"shard-1": "https://shard-1.example"},
				RecentlyMigratedClusters: map[logicalcluster.Name]bool{cluster: cas.recentlyMigrated},
			}

			forwardedTo := ""
			handler := shardRoute(t, fake, fake, http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
				forwardedTo = shardURLFrom(req.Context()).String()
			}))

			query := "?resourceVersion=" + cas.resourceVersion
			if cas.watch {
				query += "&watch=true"
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/clusters/"+cluster+"/api/v1/configmaps"+query, http.NoBody)
			req = req.WithContext(request.WithRequestInfo(req.Context(), &request.RequestInfo{
				IsResourceRequest: true,
				Verb:              cas.verb,
				APIVersion:        "v1",
				Resource:          "configmaps",
			}))

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			require.Equal(t, cas.wantStatus, rec.Code, rec.Body.String())
			if cas.wantStatus == http.StatusOK {
				assert.Equal(t, "https://shard-1.example/clusters/"+cluster+"/api/v1/configmaps"+query, forwardedTo)
			} else {
				assert.Empty(t, forwardedTo, "a rejected request must not be forwarded")
			}
			registered, released := fake.Registered.Load(), fake.Released.Load()
			assert.Equal(t, cas.wantRegistered, registered > 0)
			assert.Equal(t, registered, released, "a registered watch must be released when the request finishes")
		})
	}
}

// pathIndex resolves workspace paths and mounts, which indextest.Index does not.
type pathIndex map[string]index.Result

func (p pathIndex) Lookup(path logicalcluster.Path) (index.Result, bool) {
	result, found := p[path.String()]
	return result, found
}

func TestWithShardRoute(t *testing.T) {
	t.Parallel()

	idx := pathIndex{
		"root":         {Shard: "shard-1", Cluster: "root"},
		"root:org":     {Shard: "shard-2", Cluster: "abcdef"},
		"abcdef":       {Shard: "shard-2", Cluster: "abcdef"},
		"root:mount":   {Shard: "shard-1", URL: "https://mount.example.com"},
		"root:nowhere": {Shard: "shard-3", Cluster: "ghijkl"},
		"system:admin": {Shard: "shard-1", Cluster: "system:admin"},
	}
	shards := &indextest.Index{
		Shards: map[string]string{
			"shard-1": "https://shard-1.example",
			"shard-2": "https://shard-2.example/",
		},
	}

	cases := map[string]struct {
		url        string
		wantStatus int
		wantURL    string
	}{
		"path goes to its shard under the cluster name": {"/clusters/root:org/apis/v1?limit=5", http.StatusOK, "https://shard-2.example/clusters/abcdef/apis/v1?limit=5"},
		"name":                                  {"/clusters/abcdef/apis/v1", http.StatusOK, "https://shard-2.example/clusters/abcdef/apis/v1"},
		"no trail":                              {"/clusters/root:org", http.StatusOK, "https://shard-2.example/clusters/abcdef"},
		"trailing slash":                        {"/clusters/root:org/apis/", http.StatusOK, "https://shard-2.example/clusters/abcdef/apis/"},
		"mount goes to the shard of its parent": {"/clusters/root:mount/apis/v1", http.StatusOK, "https://shard-1.example/clusters/root:mount/apis/v1"},
		"shard without a URL":                   {"/clusters/root:nowhere/apis/v1", http.StatusForbidden, ""},
		"unknown":                               {"/clusters/root:nope/apis/v1", http.StatusForbidden, ""},
		"wildcard":                              {"/clusters/*/apis/v1", http.StatusForbidden, ""},
		"system cluster":                        {"/clusters/system:admin/apis/v1", http.StatusForbidden, ""},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			forwardedTo := ""
			handler := shardRoute(t, idx, shards, http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
				forwardedTo = shardURLFrom(req.Context()).String()
			}))

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, cas.url, http.NoBody))

			assert.Equal(t, cas.wantStatus, rec.Code)
			assert.Equal(t, cas.wantURL, forwardedTo)
		})
	}
}
