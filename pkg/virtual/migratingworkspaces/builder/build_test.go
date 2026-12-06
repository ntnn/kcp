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

package builder

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"k8s.io/apiserver/pkg/authentication/user"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"

	"github.com/kcp-dev/kcp/pkg/virtual/migratingworkspaces"
)

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestMigratingHandler_ServeHTTP(t *testing.T) {
	t.Parallel()

	admin := &user.DefaultInfo{
		Name:   "migrator",
		Groups: []string{"system:kcp:external-logical-cluster-admin"},
	}

	cases := map[string]struct {
		path     string
		cluster  *genericapirequest.Cluster
		user     user.Info
		wantCode int
		wantURL  string
	}{
		"dump":       {migratingworkspaces.HandlerPath, &genericapirequest.Cluster{Name: "abc"}, admin, http.StatusOK, "https://shard.example/clusters/abc" + migratingworkspaces.HandlerPath},
		"digest":     {migratingworkspaces.DigestHandlerPath, &genericapirequest.Cluster{Name: "abc"}, admin, http.StatusOK, "https://shard.example/clusters/abc" + migratingworkspaces.DigestHandlerPath},
		"other path": {"/api/v1/secrets", &genericapirequest.Cluster{Name: "abc"}, admin, http.StatusNotFound, ""},
		"no cluster": {migratingworkspaces.HandlerPath, nil, admin, http.StatusBadRequest, ""},
		"wildcard":   {migratingworkspaces.HandlerPath, &genericapirequest.Cluster{Wildcard: true}, admin, http.StatusBadRequest, ""},
		"no user":    {migratingworkspaces.HandlerPath, &genericapirequest.Cluster{Name: "abc"}, nil, http.StatusInternalServerError, ""},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			var forwarded *http.Request
			handler, err := newMigratingForwarder("shard.example", roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				forwarded = req
				return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
			}))
			require.NoError(t, err)

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, cas.path, http.NoBody)
			// What a client must not be able to pass on to the shard.
			req.Header.Set("Impersonate-User", "admin")
			req.Header.Add("Impersonate-Group", "system:masters")
			req.Header.Set("Impersonate-Uid", "0")
			req.Header.Set("Impersonate-Extra-Scopes", "cluster:root")
			req.Header.Set("Authorization", "Bearer caller-token")
			req.Header.Set("X-Remote-User", "admin")
			ctx := req.Context()
			if cas.cluster != nil {
				ctx = genericapirequest.WithCluster(ctx, *cas.cluster)
			}
			if cas.user != nil {
				ctx = genericapirequest.WithUser(ctx, cas.user)
			}

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req.WithContext(ctx))

			require.Equal(t, cas.wantCode, rec.Code)
			if cas.wantURL == "" {
				assert.Nil(t, forwarded, "a rejected request must not be forwarded")
				return
			}
			require.NotNil(t, forwarded)
			assert.Equal(t, cas.wantURL, forwarded.URL.String())

			identity := http.Header{}
			for key, values := range forwarded.Header {
				if strings.HasPrefix(key, "Impersonate-") || strings.HasPrefix(key, "X-Remote-") || key == "Authorization" {
					identity[key] = values
				}
			}
			assert.Equal(t, http.Header{
				"Impersonate-User":  {"migrator"},
				"Impersonate-Group": {"system:kcp:external-logical-cluster-admin"},
			}, identity, "only the authenticated caller may reach the shard")
		})
	}
}
