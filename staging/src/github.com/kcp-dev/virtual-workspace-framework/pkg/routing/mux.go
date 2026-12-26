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
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"strings"

	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/klog/v2"

	"github.com/kcp-dev/logicalcluster/v3"
	"github.com/kcp-dev/virtual-workspace-framework/framework"
)

// MuxOptions configures a Mux.
type MuxOptions struct {
	// Index resolves workspace paths to logical clusters.
	// Without it only logical cluster names are accepted.
	Index Index

	// AllowWildcard admits requests with a wildcard.
	AllowWildcard bool

	// AllowMounts admits requests for a mounted workspace.
	// The handler then gets a mount, see MountFrom, and no cluster.
	AllowMounts bool

	// StripPrefix hands the handler the path below the pattern.
	StripPrefix bool
}

// Mux routes requests to the handlers of declared patterns.
//
// For a pattern with `{cluster}` it parses the cluster from the path,
// normalizes and resolves it, so the handler only works with
// the logical cluster in the request context.
//
// A request that matches no pattern or fails any of these steps
// gets the answer of Forbidden.
type Mux struct {
	opts      MuxOptions
	mux       *http.ServeMux
	forbidden http.Handler
}

// NewMux returns a Mux without any pattern.
func NewMux(opts MuxOptions) *Mux {
	return &Mux{
		opts:      opts,
		mux:       http.NewServeMux(),
		forbidden: Forbidden(),
	}
}

// Handle registers handler for pattern and every path below it.
//
// pattern is a http.ServeMux pattern without method, host,
// multi-element wildcard or {$}.
// A pattern without {cluster} is served without a cluster.
//
// Panics on a pattern without a leading slash.
// Panics on a malformed or conflicting pattern, as http.ServeMux does.
func (mux *Mux) Handle(pattern string, handler http.Handler) {
	// http.ServeMux would take the first element as a host and never match.
	if !strings.HasPrefix(pattern, "/") {
		panic(fmt.Sprintf("routing: pattern %q must start with a slash", pattern))
	}

	handler = mux.route(handler, strings.Contains(pattern, "{"+framework.ClusterWildcard+"}"))
	pattern = strings.TrimRight(pattern, "/")

	// "/" is covered by the pattern below it.
	if pattern != "" {
		mux.mux.Handle(pattern, handler)
	}
	mux.mux.Handle(pattern+"/{"+framework.TrailWildcard+"...}", handler)
}

// ServeHTTP routes the request to the handler of the pattern it matches.
func (mux *Mux) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if !hasPlainElements(req.URL) {
		mux.forbidden.ServeHTTP(w, req)
		return
	}
	if _, pattern := mux.mux.Handler(req); pattern == "" {
		mux.forbidden.ServeHTTP(w, req)
		return
	}
	mux.mux.ServeHTTP(w, req)
}

// route returns handler behind the steps every matched request goes through.
func (mux *Mux) route(handler http.Handler, hasCluster bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ctx := req.Context()
		if hasCluster {
			var err error
			ctx, err = mux.resolve(ctx, req.PathValue(framework.ClusterWildcard))
			if err != nil {
				klog.FromContext(req.Context()).V(4).Info("rejecting request", "reason", err.Error())
				mux.forbidden.ServeHTTP(w, req)
				return
			}
		}

		req = req.WithContext(ctx)
		if mux.opts.StripPrefix {
			stripped := *req.URL
			stripped.Path = "/" + req.PathValue(framework.TrailWildcard)
			stripped.RawPath = ""
			req.URL = &stripped
		}

		handler.ServeHTTP(w, req)
	})
}

// resolve parses, normalizes and resolves the cluster segment
// and returns ctx with the result.
func (mux *Mux) resolve(ctx context.Context, segment string) (context.Context, error) {
	path, ok := Parse(segment)
	if !ok {
		return nil, fmt.Errorf("cluster %q is malformed", segment)
	}

	if path == logicalcluster.Wildcard {
		if !mux.opts.AllowWildcard {
			return nil, errors.New("the wildcard cluster is not allowed")
		}
		return request.WithCluster(ctx, request.Cluster{Wildcard: true}), nil
	}

	if mux.opts.Index == nil {
		cluster, ok := Cluster(path)
		if !ok {
			return nil, fmt.Errorf("workspace path %q cannot be resolved without an index", path)
		}
		return request.WithCluster(ctx, cluster), nil
	}

	result, ok := mux.opts.Index.Lookup(path)
	if !ok {
		return nil, fmt.Errorf("cluster %q is not in the index", path)
	}
	if result.Mount != nil {
		if !mux.opts.AllowMounts {
			return nil, fmt.Errorf("%q is a mounted workspace, for which resolving is disabled", path)
		}
		result.Cluster = ""
		return withResult(ctx, result), nil
	}

	// An index must not hand out a path as a logical cluster.
	cluster, ok := Cluster(result.Cluster.Path())
	if !ok || cluster.Wildcard {
		return nil, fmt.Errorf("the index resolved %q to %q, which is not a logical cluster name", path, result.Cluster)
	}

	return request.WithCluster(withResult(ctx, result), cluster), nil
}

// hasPlainElements checks that a URLs elements match between the
// escaped and unescaped URLs and that no element is empty, "." or ".."
// or holds a slash.
func hasPlainElements(u *url.URL) bool {
	// An escaped slash is a separator only in the decoded path.
	if strings.Count(u.Path, "/") != strings.Count(u.EscapedPath(), "/") {
		return false
	}
	if u.Path == "/" {
		return true
	}
	// fs.ValidPath has the rule wanted here, for an unrooted path without trailing slash.
	return strings.HasPrefix(u.Path, "/") && fs.ValidPath(strings.TrimSuffix(u.Path[1:], "/"))
}
