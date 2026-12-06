/*
Copyright 2021 The kcp Authors.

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
	"errors"
	"fmt"
	"net/http"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apiserver/pkg/endpoints/handlers/responsewriters"
	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/client-go/tools/cache"
	"k8s.io/klog/v2"

	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	tenancyv1alpha1 "github.com/kcp-dev/sdk/apis/tenancy/v1alpha1"
	corev1alpha1informers "github.com/kcp-dev/sdk/client/informers/externalversions/core/v1alpha1"
	tenancyv1alpha1informers "github.com/kcp-dev/sdk/client/informers/externalversions/tenancy/v1alpha1"
	"github.com/kcp-dev/virtual-workspace-framework/framework"
	"github.com/kcp-dev/virtual-workspace-framework/pkg/impersonation"
	"github.com/kcp-dev/virtual-workspace-framework/pkg/routing/target"

	"github.com/kcp-dev/kcp/pkg/authorization/shardpaths"
	"github.com/kcp-dev/kcp/pkg/index"
	indexrewriters "github.com/kcp-dev/kcp/pkg/index/rewriters"
	"github.com/kcp-dev/kcp/pkg/routing/resolve"
	"github.com/kcp-dev/kcp/pkg/server/filters"
)

func newLocalClusterIndex(
	shardName, shardBaseURL string,
	workspaceInformer tenancyv1alpha1informers.WorkspaceClusterInformer,
	logicalClusterInformer corev1alpha1informers.LogicalClusterClusterInformer,
) *index.State {
	indexState := index.New([]index.PathRewriter{
		indexrewriters.UserRewriter,
	})
	indexState.UpsertShard(shardName, shardBaseURL)

	_, _ = workspaceInformer.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj interface{}) {
			ws := obj.(*tenancyv1alpha1.Workspace)
			indexState.UpsertWorkspace(shardName, ws)
		},
		UpdateFunc: func(old, obj interface{}) {
			ws := obj.(*tenancyv1alpha1.Workspace)
			indexState.UpsertWorkspace(shardName, ws)
		},
		DeleteFunc: func(obj interface{}) {
			if final, ok := obj.(cache.DeletedFinalStateUnknown); ok {
				obj = final.Obj
			}
			ws := obj.(*tenancyv1alpha1.Workspace)
			indexState.DeleteWorkspace(shardName, ws)
		},
	})

	_, _ = logicalClusterInformer.Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj interface{}) {
			logicalCluster := obj.(*corev1alpha1.LogicalCluster)
			indexState.UpsertLogicalCluster(shardName, logicalCluster)
		},
		UpdateFunc: func(old, obj interface{}) {
			logicalCluster := obj.(*corev1alpha1.LogicalCluster)
			indexState.UpsertLogicalCluster(shardName, logicalCluster)
		},
		DeleteFunc: func(obj interface{}) {
			if final, ok := obj.(cache.DeletedFinalStateUnknown); ok {
				obj = final.Obj
			}
			logicalCluster := obj.(*corev1alpha1.LogicalCluster)
			indexState.DeleteLogicalCluster(shardName, logicalCluster)
		},
	})

	return indexState
}

// WithLocalProxy routes the requests a shard serves and resolves the logical
// cluster of those addressed to one:
//
//	/clusters/{cluster}/...
//	the unscoped paths: health checks, the shard-level paths, /version and
//	everything below /services/
//
// The cluster prefix is trimmed from the URL. Any other request gets 403, as
// does one whose cluster is malformed, unknown or hosted by another shard.
//
// Requests for mounted workspaces are not forwarded here: this handler runs in
// front of the shard's authentication filter. It only resolves the mount and
// stores it in the request context, and WithMountProxy forwards the request
// once it has been authenticated, audited and flow-controlled.
func WithLocalProxy(
	handler http.Handler,
	shardName string,
	clusterIndex resolve.Index,
) (http.Handler, error) {
	resolver, err := resolve.New(resolve.Options{
		Index:         clusterIndex,
		Shard:         shardName,
		AllowWildcard: true,
		AllowSystem:   true,
		// A logical cluster is not in the index before its LogicalCluster
		// object exists, and kcp creates that object through this handler.
		PassUnknownName: true,
		// Controllers reach a logical cluster by name and have to keep
		// working on one whose workspace is unavailable to its users.
		PassUnavailableName: true,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create cluster resolver: %w", err)
	}

	forbidden := target.Forbidden()
	scoped := resolver.StrippingHandler(withResolvedCluster(handler))

	mux := http.NewServeMux()
	mux.Handle("/", forbidden)
	cluster := "/clusters/{" + framework.ClusterWildcard + "}"
	mux.Handle(cluster, scoped)
	mux.Handle(cluster+"/{"+framework.TrailWildcard+"...}", scoped)
	for _, path := range unscopedPaths.UnsortedList() {
		mux.Handle(path, handler)
	}
	for _, prefix := range unscopedPrefixes {
		mux.Handle(prefix, handler)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !target.IsCanonical(req) {
			forbidden.ServeHTTP(w, req)
			return
		}
		mux.ServeHTTP(w, req)
	}), nil
}

// unscopedPaths are served without a logical cluster.
var unscopedPaths = sets.New("/healthz", "/livez", "/readyz", "/version").Union(shardpaths.Paths)

// unscopedPrefixes are served, with everything below them, without a logical
// cluster: the individual health checks, and the servers mounted into the
// shard, which route their own paths.
var unscopedPrefixes = []string{"/healthz/", "/livez/", "/readyz/", "/services/"}

// withResolvedCluster completes what the resolver left in the context with
// what only the shard knows.
func withResolvedCluster(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ctx := req.Context()

		if mount := resolve.MountFrom(ctx); mount != nil {
			// Impersonation needs a logical cluster to authorize against, which a
			// mount does not have. Reject it explicitly instead of letting the
			// impersonation filters fail in less obvious ways.
			if impersonation.HasHeaders(req.Header) {
				responsewriters.ErrorNegotiated(
					apierrors.NewForbidden(schema.GroupResource{}, "", errors.New("impersonation is not supported for mounted workspaces")),
					errorCodecs, schema.GroupVersion{}, w, req,
				)
				return
			}
			klog.FromContext(ctx).V(4).Info("resolved mounted workspace", "from", mount.Workspace, "to", mount.URL.Scheme+"://"+mount.URL.Host)
			handler.ServeHTTP(w, req)
			return
		}

		resolved := request.ClusterFrom(ctx)
		if resolved == nil {
			responsewriters.InternalError(w, req, errors.New("no cluster in request context"))
			return
		}
		// The storage layer needs to know about a partial metadata request to
		// get the cluster name from the storage keys of a wildcard request.
		cluster := *resolved
		cluster.PartialMetadataRequest = filters.IsPartialMetadataRequest(ctx)
		handler.ServeHTTP(w, req.WithContext(request.WithCluster(ctx, cluster)))
	})
}
