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
	"fmt"
	"net/http"
	"net/http/httputil"

	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/klog/v2"

	"github.com/kcp-dev/virtual-workspace-framework/pkg/authheaders"

	"github.com/kcp-dev/kcp/pkg/logging"
)

// WithProxyAuthHeaders does client cert termination by extracting the user and groups and
// passing them through access headers to the shard.
func WithProxyAuthHeaders(delegate http.Handler, userHeader, groupHeader string, extraHeaderPrefix string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if u, ok := request.UserFrom(r.Context()); ok {
			authheaders.SetAuthHeaders(r.Header, u, userHeader, groupHeader, extraHeaderPrefix)
		} else {
			authheaders.ClearAuthHeaders(r.Header, userHeader, groupHeader, extraHeaderPrefix)
		}

		delegate.ServeHTTP(w, r)
	}
}

func newShardReverseProxy(logger klog.Logger) *httputil.ReverseProxy {
	rewrite := func(pr *httputil.ProxyRequest) {
		shardURL := shardURLFrom(pr.In.Context())
		if shardURL == nil {
			// should not happen if wiring is correct
			utilruntime.HandleError(fmt.Errorf("no shard URL found in request context"))
			pr.Out.URL.Scheme = "https"
			pr.Out.URL.Host = "notfound"
			return
		}

		pr.Out.URL.Scheme = shardURL.Scheme
		pr.Out.URL.Host = shardURL.Host
		pr.Out.URL.Path = shardURL.Path
		pr.Out.URL.RawPath = ""
		pr.Out.URL.RawQuery = shardURL.RawQuery
	}
	return &httputil.ReverseProxy{Rewrite: rewrite, ErrorLog: logging.NewReverseProxyErrorLog(logger)}
}
