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
	"net/http/httputil"
	"net/url"

	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
)

// rewriteToBackend returns the rewrite for a mapped backend: the request path
// is appended to the path of the backend.
func rewriteToBackend(backend *url.URL) func(*httputil.ProxyRequest) {
	return func(pr *httputil.ProxyRequest) {
		pr.SetURL(backend)
		pr.Out.Host = pr.In.Host
		pr.SetXForwarded()
	}
}

// rewriteToShard sends the request to the shard URL resolved for it.
func rewriteToShard(pr *httputil.ProxyRequest) {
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
