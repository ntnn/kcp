/*
Copyright 2022 The kcp Authors.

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
	"regexp"
	"time"

	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apiserver/pkg/audit"
	"k8s.io/apiserver/pkg/endpoints/request"

	"github.com/kcp-dev/virtual-workspace-framework/framework"
	"github.com/kcp-dev/virtual-workspace-framework/pkg/routing/target"

	"github.com/kcp-dev/kcp/pkg/authorization/shardpaths"
	"github.com/kcp-dev/kcp/pkg/mounts"
	"github.com/kcp-dev/kcp/pkg/server/filters"
)

var shardNameRegExp = regexp.MustCompile(`^[a-z0-9-:]{0,61}$`)

// servicePrefix is where the cache server is mounted when embedded in a shard.
const servicePrefix = "/services/cache"

// shardWildcard names the http.ServeMux wildcard holding the shard.
const shardWildcard = "shard"

// WithScope routes the requests the cache server serves and puts their shard
// and, where the path names one, their logical cluster into the context:
//
//	/shards/{shard}/clusters/{cluster}/...
//	/shards/{shard}/...
//	the unscoped paths, as /livez and /metrics
//
// each also below /services/cache. The scope is trimmed from the URL.
// Any other request, and one whose shard or cluster is malformed, gets 403.
func WithScope(handler http.Handler) http.Handler {
	forbidden := target.Forbidden()
	scoped := withShardAndCluster(handler, forbidden)
	// Probes and scrapers reach these without a shard.
	unscopedPaths := sets.New("/livez", "/readyz", "/healthz").Union(shardpaths.Paths)

	mux := http.NewServeMux()
	mux.Handle("/", forbidden)
	for _, prefix := range []string{"", servicePrefix} {
		for path := range unscopedPaths {
			mux.Handle(prefix+path, http.StripPrefix(prefix, handler))
		}
		shard := prefix + "/shards/{" + shardWildcard + "}"
		cluster := shard + "/clusters/{" + framework.ClusterWildcard + "}"
		trail := "/{" + framework.TrailWildcard + "...}"
		mux.Handle(shard, scoped)
		mux.Handle(shard+trail, scoped)
		mux.Handle(cluster, scoped)
		mux.Handle(cluster+trail, scoped)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !target.IsCanonical(req) {
			forbidden.ServeHTTP(w, req)
			return
		}
		mux.ServeHTTP(w, req)
	})
}

func withShardAndCluster(handler, forbidden http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		shardName := req.PathValue(shardWildcard)
		if shardName != "*" && !shardNameRegExp.MatchString(shardName) {
			forbidden.ServeHTTP(w, req)
			return
		}
		ctx := request.WithShard(req.Context(), request.Shard(shardName))

		// The storage layer needs to know about a partial metadata request to
		// get the cluster name from the storage keys of a wildcard request.
		cluster := request.Cluster{PartialMetadataRequest: filters.IsPartialMetadataRequest(ctx)}
		if segment := req.PathValue(framework.ClusterWildcard); segment != "" {
			parsed, ok := target.Parse(segment).Cluster()
			if !ok {
				forbidden.ServeHTTP(w, req)
				return
			}
			cluster.Name = parsed.Name
			cluster.Wildcard = parsed.Wildcard
		}
		ctx = request.WithCluster(ctx, cluster)

		stripped := *req.URL
		stripped.Path = "/" + req.PathValue(framework.TrailWildcard)
		stripped.RawPath = ""

		req = req.Clone(ctx)
		req.URL = &stripped
		handler.ServeHTTP(w, req)
	})
}

// WithCacheShardLevelPaths enforces that shard-level URLs (see
// pkg/authorization/shardpaths) are not reachable via a shard- or
// workspace-scoped cache server URL such as
// /services/cache/shards/<sh>/clusters/<ws>/metrics. The data exposed at these
// paths is process-wide and has no per-shard or per-workspace meaning.
//
// Must run AFTER WithScope so the request context
// reflects whether either prefix was present in the original URL.
func WithCacheShardLevelPaths(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !shardpaths.Paths.Has(req.URL.Path) {
			handler.ServeHTTP(w, req)
			return
		}
		shardScope := request.ShardFrom(req.Context())
		cluster := request.ClusterFrom(req.Context())
		if !shardScope.Empty() || (cluster != nil && !cluster.Name.Empty()) {
			audit.AddAuditAnnotation(req.Context(), "shardpaths.kcp.io/rejected", req.URL.Path)
			http.Error(w, "shard-level endpoint not available at shard or workspace scope", http.StatusNotImplemented)
			return
		}
		handler.ServeHTTP(w, req)
	})
}

// WithRejectMountForwardedRequests rejects any request that arrived through a
// workspace mount proxy, which a request carrying the mount hop header did.
// Used in places where mounts traffic should not be forwarded.
func WithRejectMountForwardedRequests(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if mounts.IsForwardedByMountProxy(req.Header) {
			audit.AddAuditAnnotation(req.Context(), "mount.tenancy.kcp.io/rejected", req.URL.Path)
			http.Error(w, "the cache server cannot be the target of a workspace mount", http.StatusBadRequest)
			return
		}
		handler.ServeHTTP(w, req)
	})
}

// WithSyntheticDelay injects a synthetic delay to calls, to exacerbate timing issues and expose inconsistent client behavior.
func WithSyntheticDelay(handler http.Handler, delay time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		time.Sleep(delay)
		handler.ServeHTTP(w, req)
	})
}
