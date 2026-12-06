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
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// unsignedToken returns a JWT with the claims and a signature nobody checks,
// which is all the rewrite looks at.
func unsignedToken(t *testing.T, claims map[string]any) string {
	t.Helper()

	header, err := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	require.NoError(t, err)
	payload, err := json.Marshal(claims)
	require.NoError(t, err)

	encode := base64.RawURLEncoding.EncodeToString
	return encode(header) + "." + encode(payload) + "." + encode([]byte("signature"))
}

func TestWithInClusterServiceAccountRequestRewrite(t *testing.T) {
	t.Parallel()

	bound := func(cluster string) map[string]any {
		return map[string]any{"kubernetes.io": map[string]any{"clusterName": cluster}}
	}

	cases := map[string]struct {
		url      string
		claims   map[string]any
		sharded  bool
		expected string
	}{
		"bound token":             {"/api/v1/secrets", bound("abc"), false, "/clusters/abc/api/v1/secrets"},
		"legacy token":            {"/api/v1/secrets", map[string]any{"kubernetes.io/serviceaccount/clusterName": "abc"}, false, "/clusters/abc/api/v1/secrets"},
		"system cluster":          {"/api/v1/secrets", bound("system:admin"), false, "/clusters/system:admin/api/v1/secrets"},
		"no cluster claim":        {"/api/v1/secrets", map[string]any{"sub": "sa"}, false, "/api/v1/secrets"},
		"already scoped":          {"/clusters/def/api/v1/secrets", bound("abc"), false, "/clusters/def/api/v1/secrets"},
		"service path":            {"/services/x/api", bound("abc"), false, "/services/x/api"},
		"sharded request":         {"/api/v1/secrets", bound("abc"), true, "/api/v1/secrets"},
		"claim is a path":         {"/api/v1/secrets", bound("root:org"), false, "/api/v1/secrets"},
		"claim is the wildcard":   {"/api/v1/secrets", bound("*"), false, "/api/v1/secrets"},
		"claim leaves the prefix": {"/api/v1/secrets", bound("../services/admin"), false, "/api/v1/secrets"},
		"claim holds a slash":     {"/api/v1/secrets", bound("abc/api/v1/namespaces"), false, "/api/v1/secrets"},
		"claim is empty":          {"/api/v1/secrets", bound(""), false, "/api/v1/secrets"},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			var got string
			handler := WithInClusterServiceAccountRequestRewrite(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
				got = req.URL.Path
			}))

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, cas.url, http.NoBody)
			req.Header.Set("Authorization", "Bearer "+unsignedToken(t, cas.claims))
			if cas.sharded {
				req.Header.Set("X-Kubernetes-Sharded-Request", "true")
			}
			handler.ServeHTTP(httptest.NewRecorder(), req)

			assert.Equal(t, cas.expected, got)
		})
	}
}
