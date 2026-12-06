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

package mapped

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	genericapiserver "k8s.io/apiserver/pkg/server"
	certutil "k8s.io/client-go/util/cert"

	"github.com/kcp-dev/virtual-workspace-framework/framework"
	"github.com/kcp-dev/virtual-workspace-framework/pkg/handler"

	"github.com/kcp-dev/kcp/pkg/routing/mapping"
)

// mappingTo returns a mapping of path to the backend, with the files a
// mapping needs to reach it.
func mappingTo(t *testing.T, path string, backend *httptest.Server) mapping.Mapping {
	t.Helper()

	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.crt")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: backend.Certificate().Raw,
	}), 0o600))

	cert, key, err := certutil.GenerateSelfSignedCertKey("mapped-test", nil, nil)
	require.NoError(t, err)
	certFile, keyFile := filepath.Join(dir, "client.crt"), filepath.Join(dir, "client.key")
	require.NoError(t, os.WriteFile(certFile, cert, 0o600))
	require.NoError(t, os.WriteFile(keyFile, key, 0o600))

	return mapping.Mapping{
		Path:            path,
		Backend:         backend.URL + "/base",
		BackendServerCA: ca,
		ProxyClientCert: certFile,
		ProxyClientKey:  keyFile,
	}
}

func TestNewVirtualWorkspaces_forwards(t *testing.T) {
	t.Parallel()

	var gotPath string
	var gotHeader http.Header
	backend := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		gotPath = req.URL.RequestURI()
		gotHeader = req.Header.Clone()
	}))
	t.Cleanup(backend.Close)

	vws, err := NewVirtualWorkspaces("/services",
		[]mapping.Mapping{mappingTo(t, "/services/example/clusters/{cluster}/", backend)},
		sets.New("apiexport"))
	require.NoError(t, err)
	require.Len(t, vws, 1)
	assert.Equal(t, "mapped:/services/example/clusters/{cluster}", vws[0].Name)
	assert.Equal(t, []string{"/services/example/clusters/{cluster}"}, vws[0].Patterns)

	// The framework resolves the root path, strips the prefix and authenticates
	// before the handler runs.
	accepted, prefix, ctx := vws[0].ResolveRootPath(t.Context(), framework.NewPathMatch(
		"/services/example/clusters/abc/api/v1/secrets", "api/v1/secrets", map[string]string{"cluster": "abc"}))
	require.True(t, accepted)
	require.Equal(t, "/services/example/clusters/abc", prefix)
	ctx = genericapirequest.WithUser(ctx, &user.DefaultInfo{Name: "alice", Groups: []string{"dev"}})

	proxy, err := vws[0].VirtualWorkspace.(*handler.VirtualWorkspace).HandlerFactory(genericapiserver.CompletedConfig{})
	require.NoError(t, err)

	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/secrets?limit=5", http.NoBody)
	req.Header.Set("X-Remote-User", "admin")
	req.Header.Set("X-Remote-Group", "system:masters")
	req.Header.Set("Impersonate-User", "admin")
	req.Header.Set("Authorization", "Bearer caller-token")
	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, "/base/services/example/clusters/abc/api/v1/secrets?limit=5", gotPath, "the backend gets the path the client asked for")
	assert.Equal(t, []string{"alice"}, gotHeader.Values("X-Remote-User"))
	assert.Equal(t, []string{"dev"}, gotHeader.Values("X-Remote-Group"))
	assert.Empty(t, gotHeader.Values("Impersonate-User"))
	assert.Empty(t, gotHeader.Values("Authorization"))
}

func TestNewVirtualWorkspaces_invalid(t *testing.T) {
	t.Parallel()

	backend := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(backend.Close)

	cases := map[string]struct {
		path    string
		wantErr string
	}{
		"built-in virtual workspace":        {"/services/apiexport/extra", `"apiexport" is a built-in virtual workspace`},
		"built-in virtual workspace itself": {"/services/apiexport", `"apiexport" is a built-in virtual workspace`},
		"outside the prefix":                {"/other/example", "the path must be below /services/"},
		"the prefix":                        {"/services/", "the path must be below /services/"},
		"sibling of the prefix":             {"/servicesx/example", "the path must be below /services/"},
		"root":                              {"/", "the path must be below /services/"},
		"wildcard as name":                  {"/services/{cluster}", "must not be a wildcard"},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			vws, err := NewVirtualWorkspaces("/services", []mapping.Mapping{mappingTo(t, cas.path, backend)}, sets.New("apiexport"))
			require.ErrorContains(t, err, cas.wantErr)
			assert.Nil(t, vws)
		})
	}
}

func TestNewVirtualWorkspaces_missingCertificates(t *testing.T) {
	t.Parallel()

	vws, err := NewVirtualWorkspaces("/services", []mapping.Mapping{{
		Path:    "/services/example",
		Backend: "https://example.invalid",
	}}, sets.New[string]())
	require.ErrorContains(t, err, "reading CA file", "a mapping must not be served without verifying its backend")
	assert.Nil(t, vws)
}

func TestAuthorize(t *testing.T) {
	t.Parallel()

	alice := &user.DefaultInfo{Name: "alice"}

	cases := map[string]struct {
		attrs    authorizer.AttributesRecord
		expected authorizer.Decision
	}{
		"authenticated": {authorizer.AttributesRecord{User: alice, Verb: "get"}, authorizer.DecisionAllow},
		"impersonation": {authorizer.AttributesRecord{User: alice, Verb: "impersonate"}, authorizer.DecisionDeny},
		"anonymous":     {authorizer.AttributesRecord{User: &user.DefaultInfo{Name: user.Anonymous}, Verb: "get"}, authorizer.DecisionDeny},
		"no user":       {authorizer.AttributesRecord{Verb: "get"}, authorizer.DecisionDeny},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			decision, _, err := authorize(t.Context(), cas.attrs)
			require.NoError(t, err)
			assert.Equal(t, cas.expected, decision)
		})
	}
}
