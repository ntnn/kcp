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
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/endpoints/handlers/responsewriters"
	"k8s.io/apiserver/pkg/endpoints/request"
	kubernetesscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/klog/v2"

	"github.com/kcp-dev/logicalcluster/v3"
	"github.com/kcp-dev/virtual-workspace-framework/framework"
	"github.com/kcp-dev/virtual-workspace-framework/pkg/routing/target"

	"github.com/kcp-dev/kcp/pkg/routing/resolve"
)

// shardRouteIndex is what routing to a shard needs from the index.
type shardRouteIndex interface {
	BaseURL(shardName string) (string, bool)
	RecentlyMigrated(cluster logicalcluster.Name) bool
	ClusterContext(parent context.Context, cluster logicalcluster.Name) (context.Context, context.CancelFunc)
}

type shardURLKeyType int

const shardURLKey shardURLKeyType = iota

func withShardURL(parent context.Context, shardURL *url.URL) context.Context {
	return context.WithValue(parent, shardURLKey, shardURL)
}

// shardURLFrom returns the URL the request is forwarded to, nil if it is not
// routed to a shard.
func shardURLFrom(ctx context.Context) *url.URL {
	shardURL, _ := ctx.Value(shardURLKey).(*url.URL)
	return shardURL
}

// withShardRoute puts the URL of the resolved logical cluster on its shard
// into the context. A request for a mounted workspace goes to the shard of the
// parent workspace, which forwards it to the mount.
func withShardRoute(next http.Handler, idx shardRouteIndex) http.Handler {
	forbidden := target.Forbidden()

	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ctx := req.Context()
		logger := klog.FromContext(ctx)

		var segment string
		var clusterName logicalcluster.Name
		switch cluster, mount := request.ClusterFrom(ctx), resolve.MountFrom(ctx); {
		case mount != nil:
			_, name := mount.Workspace.Split()
			segment = mount.ParentCluster.Path().Join(name).String()
		case cluster == nil:
			responsewriters.InternalError(w, req, errors.New("no cluster in request context"))
			return
		case cluster.Wildcard || cluster.Name.Empty():
			// A request across all logical clusters has no shard.
			forbidden.ServeHTTP(w, req)
			return
		default:
			clusterName = cluster.Name
			segment = clusterName.String()
		}

		shardName := resolve.ShardNameFrom(ctx)
		baseURL, found := idx.BaseURL(shardName)
		if !found {
			logger.V(4).Info("unknown shard", "shard", shardName)
			forbidden.ServeHTTP(w, req)
			return
		}
		shardURL, err := url.Parse(baseURL)
		if err != nil {
			responsewriters.InternalError(w, req, err)
			return
		}

		// A watch that continues from a resourceVersion of the shard the
		// cluster was migrated away from has to relist. Lists do not: one
		// with a lower resourceVersion gets the right objects from the new
		// shard, one with a higher gets a 504 from it.
		if !clusterName.Empty() && idx.RecentlyMigrated(clusterName) && isInProgressWatch(req) {
			err := apierrors.NewResourceExpired(fmt.Sprintf("logical cluster %q was recently migrated to another shard; watches with an explicit resourceVersion are temporarily denied to force a relist against the new shard", clusterName))
			responsewriters.ErrorNegotiated(err, kubernetesscheme.Codecs, schema.GroupVersion{}, w, req)
			return
		}

		shardURL.Path = strings.TrimSuffix(shardURL.Path, "/") + "/clusters/" + segment
		if trail := req.PathValue(framework.TrailWildcard); trail != "" {
			shardURL.Path += "/" + trail
		}
		shardURL.RawQuery = req.URL.RawQuery
		logger.V(4).Info("routing to shard", "cluster", segment, "to", shardURL)
		ctx = withShardURL(ctx, shardURL)

		// A watch ends when its cluster is migrated or deleted.
		if !clusterName.Empty() && isWatchRequest(req) {
			var cancel context.CancelFunc
			ctx, cancel = idx.ClusterContext(ctx, clusterName)
			defer cancel()
		}

		next.ServeHTTP(w, req.WithContext(ctx))
	})
}

func isWatchRequest(req *http.Request) bool {
	if info, ok := request.RequestInfoFrom(req.Context()); ok && info.IsResourceRequest {
		return info.Verb == "watch"
	}
	switch req.URL.Query().Get("watch") {
	case "true", "1":
		return true
	}
	return false
}

func isInProgressWatch(req *http.Request) bool {
	rv := req.URL.Query().Get("resourceVersion")
	if rv == "" || rv == "0" {
		return false
	}
	return isWatchRequest(req)
}
