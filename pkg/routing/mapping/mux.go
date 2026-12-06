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
	"errors"
	"fmt"
	"net/http"

	"github.com/kcp-dev/virtual-workspace-framework/pkg/routing/target"
)

// Route is a mapping with the handler serving it.
type Route struct {
	Mapping Mapping
	Handler http.Handler
}

// MuxOptions configures the route table.
type MuxOptions struct {
	Routes []Route
	// Resolve wraps the handler of every route that is for a cluster with the
	// resolution of that cluster. Required if there is such a route.
	Resolve func(Mapping, http.Handler) http.Handler
}

// NewMux returns the route table of the routes.
// Requests matching no route, and requests with a non-canonical path, get 403.
func NewMux(opts MuxOptions) (http.Handler, error) {
	forbidden := target.Forbidden()

	mux := http.NewServeMux()
	rootMapped := false
	for _, route := range opts.Routes {
		handler := route.Handler
		if handler == nil {
			return nil, fmt.Errorf("route for path %q has no handler", route.Mapping.Path)
		}
		if route.Mapping.HasCluster() {
			if opts.Resolve == nil {
				return nil, fmt.Errorf("route for path %q is for a cluster, but there is nothing to resolve it", route.Mapping.Path)
			}
			handler = opts.Resolve(route.Mapping, handler)
		}
		for _, pattern := range route.Mapping.patterns() {
			if err := handle(mux, pattern, handler); err != nil {
				return nil, fmt.Errorf("routing path %q: %w", route.Mapping.Path, err)
			}
			rootMapped = rootMapped || pattern == "/"
		}
	}
	if !rootMapped {
		mux.Handle("/", forbidden)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !target.IsCanonical(req) {
			forbidden.ServeHTTP(w, req)
			return
		}
		mux.ServeHTTP(w, req)
	}), nil
}

// handle registers the pattern, returning what http.ServeMux panics with for
// a malformed or conflicting pattern.
func handle(mux *http.ServeMux, pattern string, handler http.Handler) error {
	var err error
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				err = errors.New(fmt.Sprint(recovered))
			}
		}()
		mux.Handle(pattern, handler)
	}()
	return err
}
