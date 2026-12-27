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

package virtualresources

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"k8s.io/apiserver/pkg/authentication/user"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/client-go/rest"
	"k8s.io/klog/v2"

	"github.com/kcp-dev/kcp/pkg/proxy/authheaders"
)

// recordingTransport records the request it is given instead of sending it.
type recordingTransport struct {
	got *http.Request
}

func (r *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.got = req
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       http.NoBody,
		Request:    req,
	}, nil
}

// serveVirtualResource sends req through the handler for a virtual resource
// and returns the answer and the request the virtual workspace got, nil if it got none.
func serveVirtualResource(t *testing.T, req *http.Request) (*httptest.ResponseRecorder, *http.Request) {
	t.Helper()

	transport := &recordingTransport{}
	cfg := &rest.Config{Host: "https://vw.example.com", Transport: transport}
	handler, err := newVirtualResourceHandler(klog.Background(), cfg, "https://vw.example.com/services/ephemeral/cluster/export", "cluster")
	require.NoError(t, err)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec, transport.got
}

// The virtual workspace authorizes whoever these headers name, and asking a
// provider's webhook "who is this for" is the point of the feature. Without
// them the connection's own identity -- this shard -- is what arrives.
func TestForwardsTheCallersIdentity(t *testing.T) {
	t.Parallel()

	ctx := genericapirequest.WithUser(t.Context(), &user.DefaultInfo{
		Name:   "alice",
		Groups: []string{"team-a", "system:authenticated"},
		Extra:  map[string][]string{"authentication.kcp.io/scopes": {"cluster:root"}},
	})
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "https://shard.example.com/apis/s3.dev/v1alpha1/bucketinfos", http.NoBody)

	rec, got := serveVirtualResource(t, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, got, "the request must reach the virtual workspace")
	header := got.Header

	require.Equal(t, "https://vw.example.com/services/ephemeral/cluster/export/clusters/cluster/apis/s3.dev/v1alpha1/bucketinfos", got.URL.String())
	require.Equal(t, "alice", header.Get(authheaders.DefaultUserHeader))
	require.Equal(t, []string{"team-a", "system:authenticated"}, header.Values(authheaders.DefaultGroupHeader))
	require.Equal(t, []string{"cluster:root"},
		header.Values(authheaders.DefaultExtraHeaderPrefix+"authentication.kcp.io%2Fscopes"),
		"extras carry warrants and scopes, which the far end needs to authorize as this user")
}

// A client that sets the headers itself must not be believed: the far end
// trusts them because of the connection they arrive on, so anything a client
// sent has to be replaced, not merged.
func TestStripsClientSuppliedIdentity(t *testing.T) {
	t.Parallel()

	ctx := genericapirequest.WithUser(t.Context(), &user.DefaultInfo{Name: "alice"})
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "https://shard.example.com/apis/s3.dev/v1alpha1/bucketinfos", http.NoBody)
	req.Header.Set(authheaders.DefaultUserHeader, "system:masters-please")
	req.Header.Add(authheaders.DefaultGroupHeader, "system:masters")
	req.Header.Set(authheaders.DefaultExtraHeaderPrefix+"smuggled", "yes")

	rec, got := serveVirtualResource(t, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NotNil(t, got, "the request must reach the virtual workspace")
	header := got.Header

	require.Equal(t, "alice", header.Get(authheaders.DefaultUserHeader))
	require.Empty(t, header.Values(authheaders.DefaultGroupHeader),
		"a group the client asked for must not survive")
	require.Empty(t, header.Values(authheaders.DefaultExtraHeaderPrefix+"smuggled"))
}

// An unauthenticated request should not reach here. If one does it must not
// be forwarded: the virtual workspace would take the shard for the caller.
func TestRejectsRequestWithoutCaller(t *testing.T) {
	t.Parallel()

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://shard.example.com/apis/s3.dev/v1alpha1/bucketinfos", http.NoBody)
	req.Header.Set(authheaders.DefaultUserHeader, "nobody")

	rec, got := serveVirtualResource(t, req)

	require.Equal(t, http.StatusForbidden, rec.Code)
	require.Nil(t, got, "the request must not reach the virtual workspace")
}
