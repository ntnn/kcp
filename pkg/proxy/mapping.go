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
	"net/http/httputil"
	"net/url"
	"os"
	"strings"

	"sigs.k8s.io/yaml"

	"k8s.io/klog/v2"

	"github.com/kcp-dev/kcp/pkg/logging"
	"github.com/kcp-dev/kcp/pkg/proxy/authheaders"
	"github.com/kcp-dev/kcp/pkg/proxy/metrics"
	"github.com/kcp-dev/kcp/pkg/server/proxy"
	"github.com/kcp-dev/kcp/pkg/server/proxy/types"
)

func loadMappings(filename string) ([]types.PathMapping, error) {
	mappingData, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	var mapping []types.PathMapping
	if err := yaml.Unmarshal(mappingData, &mapping); err != nil {
		return nil, err
	}

	if err := validateMappings(mapping); err != nil {
		return nil, err
	}

	return mapping, nil
}

func validateMappings(mappings []types.PathMapping) error {
	seen := map[string]bool{}
	for _, m := range mappings {
		path := m.Path
		if !strings.HasPrefix(path, "/") {
			return fmt.Errorf("invalid mapping path %q: it must start with a slash", path)
		}
		if seen[strings.TrimRight(path, "/")] {
			return fmt.Errorf("invalid mapping path %q: it is mapped more than once", path)
		}
		seen[strings.TrimRight(path, "/")] = true

		if isShardMapping(m) {
			continue
		}
		// /clusters/ is routed by the built-in shard handler; a more specific
		// mapping below it would take precedence in the mux.
		if strings.HasPrefix(path, "/clusters/") {
			return fmt.Errorf("invalid mapping path %q: paths below /clusters/ are reserved", path)
		}

		wildcards := strings.Count(path, "{")
		if wildcards == 0 {
			continue
		}
		if wildcards > 1 || !slices.Contains(strings.Split(path, "/"), clusterWildcard) {
			return fmt.Errorf("invalid mapping path %q: it can have %s once, as a whole path element, and no other path wildcard", path, clusterWildcard)
		}
	}

	return nil
}

func isShardMapping(m types.PathMapping) bool {
	return m.Path == "/clusters/"
}

func NewHandler(ctx context.Context, mappings []types.PathMapping) (http.Handler, error) {
	handlers := proxy.HttpHandler{
		Mappings: types.HttpHandlerMappings{},
	}

	logger := klog.FromContext(ctx)
	for _, m := range mappings {
		logger.WithValues("mapping", m).V(2).Info("adding mapping")

		u, err := url.Parse(m.Backend)
		if err != nil {
			return nil, fmt.Errorf("failed to create path mapping for path %q: failed to parse URL %q: %w", m.Path, m.Backend, err)
		}

		transport, err := newTransport(m.ProxyClientCert, m.ProxyClientKey, m.BackendServerCA)
		if err != nil {
			return nil, fmt.Errorf("failed to create path mapping for path %q: %w", m.Path, err)
		}

		handler := newMappingHandler(logger, m, u, transport)

		logger.V(2).WithValues("path", m.Path).Info("adding handler")
		if m.Path == "/" {
			handlers.DefaultHandler = handler
		} else {
			handlers.Mappings = append(handlers.Mappings, types.HttpHandlerMapping{
				Weight:  len(m.Path),
				Path:    m.Path,
				Handler: handler,
			})
		}
	}

	handlers.Mappings.Sort()

	return &handlers, nil
}

// newMappingHandler returns the handler that reverse-proxies the requests of
// one path mapping to its backend, forwarding the authenticated identity in the
// mapping's request headers.
func newMappingHandler(logger klog.Logger, m types.PathMapping, backend *url.URL, transport http.RoundTripper) http.Handler {
	headers := authheaders.ForMapping(m)

	// Stamp the identity in the transport, after httputil.ReverseProxy has
	// removed the hop-by-hop headers the client named in its Connection header.
	transport = headers.RoundTripper(transport)

	var handler http.Handler
	if isShardMapping(m) {
		clusterProxy := newShardReverseProxy(logger)
		clusterProxy.Transport = transport
		clusterProxy.ErrorHandler = metrics.NewProxyErrorHandler()
		handler = clusterProxy
	} else {
		// TODO: handle virtual workspace apiservers per shard
		proxy := httputil.NewSingleHostReverseProxy(backend)
		proxy.Transport = transport
		proxy.ErrorHandler = metrics.NewProxyErrorHandler()
		proxy.ErrorLog = logging.NewReverseProxyErrorLog(logger)
		handler = proxy
	}

	return headers.Guard(handler)
}
