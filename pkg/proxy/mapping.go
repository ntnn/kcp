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

package proxy

import (
	"context"
	"fmt"
	"net/http"

	"k8s.io/klog/v2"

	"github.com/kcp-dev/virtual-workspace-framework/pkg/routing/forward"

	"github.com/kcp-dev/kcp/pkg/index"
	"github.com/kcp-dev/kcp/pkg/logging"
	"github.com/kcp-dev/kcp/pkg/proxy/metrics"
	"github.com/kcp-dev/kcp/pkg/routing/mapping"
	"github.com/kcp-dev/kcp/pkg/routing/resolve"
)

// routerOptions configures the route table of the front-proxy.
type routerOptions struct {
	Mappings []mapping.Mapping
	Index    index.Index
	// Authenticate wraps a handler with the authentication of the
	// front-proxy. It runs once the cluster of the request is resolved.
	Authenticate func(http.Handler) http.Handler
}

// newRouter returns the handler routing requests to the mapped backends.
func newRouter(ctx context.Context, opts routerOptions) (http.Handler, error) {
	logger := klog.FromContext(ctx)

	// Logical clusters are reached one at a time and by their public names only.
	shardResolver, err := resolve.New(resolve.Options{Index: opts.Index})
	if err != nil {
		return nil, err
	}
	// A mapped backend may serve requests across all logical clusters.
	mappedResolver, err := resolve.New(resolve.Options{
		Index:         opts.Index,
		AllowWildcard: true,
	})
	if err != nil {
		return nil, err
	}

	routes := make([]mapping.Route, 0, len(opts.Mappings))
	for _, m := range opts.Mappings {
		logger.V(2).Info("adding mapping", "mapping", m)

		backend, err := m.BackendURL()
		if err != nil {
			return nil, fmt.Errorf("failed to create path mapping for path %q: %w", m.Path, err)
		}
		transport, err := m.Transport()
		if err != nil {
			return nil, fmt.Errorf("failed to create path mapping for path %q: %w", m.Path, err)
		}

		rewrite := rewriteToBackend(backend)
		if m.IsShards() {
			rewrite = rewriteToShard
		}
		// The backend authenticates tokens and evaluates impersonation
		// itself, so the caller's credentials are passed on.
		handler, err := forward.New(forward.Options{
			Rewrite:           rewrite,
			Transport:         transport,
			Identity:          forward.IdentityRequestHeader,
			PassCredentials:   true,
			UserHeader:        m.UserHeader,
			GroupHeader:       m.GroupHeader,
			ExtraHeaderPrefix: m.ExtraHeaderPrefix,
			ErrorHandler:      metrics.NewProxyErrorHandler(),
			ErrorLog:          logging.NewReverseProxyErrorLog(logger),
		})
		if err != nil {
			return nil, fmt.Errorf("failed to create path mapping for path %q: %w", m.Path, err)
		}
		handler = opts.Authenticate(handler)
		if m.IsShards() {
			handler = withShardRoute(handler, opts.Index)
		}

		routes = append(routes, mapping.Route{
			Mapping: m,
			Handler: handler,
		})
	}

	return mapping.NewMux(mapping.MuxOptions{
		Routes: routes,
		Resolve: func(m mapping.Mapping, next http.Handler) http.Handler {
			if m.IsShards() {
				return shardResolver.Handler(next)
			}
			return mappedResolver.Handler(next)
		},
	})
}
