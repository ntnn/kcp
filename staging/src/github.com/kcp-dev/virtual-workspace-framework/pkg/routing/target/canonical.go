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

package target

import (
	"net/http"
	"path"
)

// IsCanonical reports whether the request path is the one an http.ServeMux
// routes on. The mux answers any other path, with empty, "." or ".." elements,
// with a redirect instead of matching it.
func IsCanonical(req *http.Request) bool {
	escaped := req.URL.EscapedPath()
	return cleanPath(escaped) == escaped
}

// cleanPath is http.ServeMux's path canonicalization: path.Clean keeping a
// trailing slash.
func cleanPath(p string) string {
	if p == "" {
		return "/"
	}
	if p[0] != '/' {
		p = "/" + p
	}
	np := path.Clean(p)
	if p[len(p)-1] == '/' && np != "/" {
		np += "/"
	}
	return np
}
