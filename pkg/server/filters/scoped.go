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

package filters

import (
	"net/http"

	"k8s.io/apiserver/pkg/endpoints/request"

	"github.com/kcp-dev/virtual-workspace-framework/pkg/routing"
)

// WithScopedBypass sends requests for a logical cluster, the cluster wildcard
// or a mounted workspace straight into chain, and only the others through mux.
func WithScopedBypass(mux, chain http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ctx := req.Context()
		cluster := request.ClusterFrom(ctx)
		scoped := cluster != nil && (cluster.Wildcard || !cluster.Name.Empty())
		if scoped || routing.MountFrom(ctx) != nil {
			chain.ServeHTTP(w, req)
			return
		}
		mux.ServeHTTP(w, req)
	})
}
