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

package resolve

import (
	"errors"
	"net/http"

	"k8s.io/apiserver/pkg/endpoints/handlers/responsewriters"

	"github.com/kcp-dev/virtual-workspace-framework/framework"
	"github.com/kcp-dev/virtual-workspace-framework/pkg/routing/target"
)

// Handler resolves the cluster of every request before calling next.
// It is registered on http.ServeMux patterns that declare the cluster as the
// framework.ClusterWildcard. The URL is left as it is.
func (resolver *Resolver) Handler(next http.Handler) http.Handler {
	forbidden := target.Forbidden()

	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ctx, err := resolver.Resolve(req.Context(), req.PathValue(framework.ClusterWildcard))
		if err != nil {
			writeError(w, req, err, forbidden)
			return
		}
		next.ServeHTTP(w, req.WithContext(ctx))
	})
}

// StrippingHandler is Handler, and reduces the URL path to what the
// framework.TrailWildcard of the pattern matched.
func (resolver *Resolver) StrippingHandler(next http.Handler) http.Handler {
	return resolver.Handler(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		stripped := *req.URL
		stripped.Path = "/" + req.PathValue(framework.TrailWildcard)
		stripped.RawPath = ""

		req = req.Clone(req.Context())
		req.URL = &stripped
		next.ServeHTTP(w, req)
	}))
}

func writeError(w http.ResponseWriter, req *http.Request, err error, forbidden http.Handler) {
	var unavailable *UnavailableError
	switch {
	case errors.Is(err, ErrForbidden):
		forbidden.ServeHTTP(w, req)
	case errors.As(err, &unavailable):
		http.Error(w, "Not available.", unavailable.Code)
	case errors.Is(err, ErrMountInvalid):
		http.Error(w, "The mount target of the workspace is invalid.", http.StatusServiceUnavailable)
	default:
		responsewriters.InternalError(w, req, err)
	}
}
