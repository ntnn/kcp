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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"k8s.io/apiserver/pkg/endpoints/request"

	"github.com/kcp-dev/logicalcluster/v3"

	"github.com/kcp-dev/kcp/pkg/index"
)

// fakeIndex answers lookups from a map keyed by path.
type fakeIndex map[string]index.Result

func (f fakeIndex) Lookup(path logicalcluster.Path) (index.Result, bool) {
	result, found := f[path.String()]
	return result, found
}

func testIndex() fakeIndex {
	return fakeIndex{
		"root":           {Shard: "alpha", Cluster: "root", Type: logicalcluster.NewPath("root:root")},
		"abc":            {Shard: "alpha", Cluster: "abc", Type: logicalcluster.NewPath("root:universal")},
		"root:org":       {Shard: "alpha", Cluster: "abc", Type: logicalcluster.NewPath("root:universal")},
		"root:remote":    {Shard: "beta", Cluster: "def", Type: logicalcluster.NewPath("root:universal")},
		"def":            {Shard: "beta", Cluster: "def", Type: logicalcluster.NewPath("root:universal")},
		"root:broken":    {Shard: "alpha", Cluster: "ghi", ErrorCode: http.StatusServiceUnavailable},
		"ghi":            {Shard: "alpha", Cluster: "ghi", ErrorCode: http.StatusServiceUnavailable},
		"root:mount":     {Shard: "alpha", URL: "https://mount.example.com/clusters/target"},
		"root:badmount":  {Shard: "alpha", URL: "http://mount.example.com"},
		"orphan:mount":   {Shard: "alpha", URL: "https://mount.example.com"},
		"system:admin":   {Shard: "alpha", Cluster: "system:admin"},
		"root:far:mount": {Shard: "beta", URL: "https://mount.example.com"},
		"root:far":       {Shard: "beta", Cluster: "jkl"},
	}
}

// resolved is what a Resolver left in the context.
type resolved struct {
	cluster       *request.Cluster
	shard         string
	workspaceType logicalcluster.Path
	mount         *Mount
}

func TestResolver_Resolve(t *testing.T) {
	t.Parallel()

	abc := resolved{
		cluster:       &request.Cluster{Name: "abc"},
		shard:         "alpha",
		workspaceType: logicalcluster.NewPath("root:universal"),
	}

	cases := map[string]struct {
		opts     Options
		segment  string
		expected resolved
		wantErr  error
	}{
		"name":                         {Options{}, "abc", abc, nil},
		"path is rewritten to a name":  {Options{}, "root:org", abc, nil},
		"empty":                        {Options{}, "", resolved{}, ErrForbidden},
		"malformed":                    {Options{}, "Bad!", resolved{}, ErrForbidden},
		"unknown path":                 {Options{}, "root:nope", resolved{}, ErrForbidden},
		"unknown name":                 {Options{}, "nope", resolved{}, ErrForbidden},
		"unknown name passed":          {Options{PassUnknownName: true}, "nope", resolved{cluster: &request.Cluster{Name: "nope"}}, nil},
		"unknown path is never passed": {Options{PassUnknownName: true}, "root:nope", resolved{}, ErrForbidden},
		"wildcard":                     {Options{}, "*", resolved{}, ErrForbidden},
		"wildcard allowed":             {Options{AllowWildcard: true}, "*", resolved{cluster: &request.Cluster{Wildcard: true}}, nil},
		"system name":                  {Options{}, "system:admin", resolved{}, ErrForbidden},
		"unknown system name is not passed without AllowSystem": {Options{PassUnknownName: true}, "system:nope", resolved{}, ErrForbidden},
		"system name allowed": {Options{AllowSystem: true}, "system:admin", resolved{
			cluster: &request.Cluster{Name: "system:admin"},
			shard:   "alpha",
		}, nil},
		"unavailable":                      {Options{}, "root:broken", resolved{}, &UnavailableError{Code: http.StatusServiceUnavailable}},
		"unavailable name":                 {Options{}, "ghi", resolved{}, &UnavailableError{Code: http.StatusServiceUnavailable}},
		"unavailable path is never passed": {Options{PassUnavailableName: true}, "root:broken", resolved{}, &UnavailableError{Code: http.StatusServiceUnavailable}},
		"unavailable name passed": {Options{PassUnavailableName: true}, "ghi", resolved{
			cluster: &request.Cluster{Name: "ghi"},
			shard:   "alpha",
		}, nil},
		"other shard, every shard accepted": {Options{}, "root:remote", resolved{
			cluster:       &request.Cluster{Name: "def"},
			shard:         "beta",
			workspaceType: logicalcluster.NewPath("root:universal"),
		}, nil},
		"this shard":                {Options{Shard: "alpha"}, "root:org", abc, nil},
		"other shard":               {Options{Shard: "alpha"}, "root:remote", resolved{}, ErrForbidden},
		"name on other shard":       {Options{Shard: "alpha"}, "def", resolved{}, ErrForbidden},
		"mount on other shard":      {Options{Shard: "alpha"}, "root:far:mount", resolved{}, ErrForbidden},
		"mount with invalid target": {Options{}, "root:badmount", resolved{}, ErrMountInvalid},
		"mount without parent":      {Options{}, "orphan:mount", resolved{}, ErrForbidden},
		"mount": {Options{}, "root:mount", resolved{
			shard: "alpha",
			mount: &Mount{
				Workspace:     logicalcluster.NewPath("root:mount"),
				ParentCluster: "root",
			},
		}, nil},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			opts := cas.opts
			opts.Index = testIndex()
			resolver, err := New(opts)
			require.NoError(t, err)

			ctx, err := resolver.Resolve(t.Context(), cas.segment)
			if cas.wantErr != nil {
				require.Equal(t, cas.wantErr, err)
				assert.Nil(t, ctx, "a rejected segment must not yield a context")
				return
			}
			require.NoError(t, err)

			got := resolved{
				cluster:       request.ClusterFrom(ctx),
				shard:         ShardNameFrom(ctx),
				workspaceType: WorkspaceTypeFrom(ctx),
				mount:         MountFrom(ctx),
			}
			if got.mount != nil {
				assert.Equal(t, "https://mount.example.com/clusters/target", got.mount.URL.String())
				got.mount.URL = nil
			}
			assert.Equal(t, cas.expected, got)
		})
	}
}

func TestNew(t *testing.T) {
	t.Parallel()

	resolver, err := New(Options{})
	require.ErrorContains(t, err, "an index is required")
	assert.Nil(t, resolver)
}

func TestWithShardName(t *testing.T) {
	t.Parallel()

	ctx, holder := WithShardNameHolder(t.Context())
	again, same := WithShardNameHolder(ctx)
	assert.Equal(t, ctx, again, "a context with a holder is returned as is")
	assert.Same(t, holder, same)

	ctx = WithShardName(ctx, "alpha")
	assert.Equal(t, "alpha", ShardNameFrom(ctx))
	assert.Equal(t, "alpha", holder.Name, "the holder must learn the shard name")
	assert.Empty(t, ShardNameFrom(t.Context()))
}

func TestResolver_Handler(t *testing.T) {
	t.Parallel()

	type result struct {
		code    int
		path    string
		cluster *request.Cluster
	}

	cases := map[string]struct {
		url      string
		expected result
	}{
		"name":                 {"/keep/clusters/abc/apis/v1", result{http.StatusOK, "/keep/clusters/abc/apis/v1", &request.Cluster{Name: "abc"}}},
		"path":                 {"/keep/clusters/root:org/apis/v1", result{http.StatusOK, "/keep/clusters/root:org/apis/v1", &request.Cluster{Name: "abc"}}},
		"stripped":             {"/clusters/root:org/apis/v1", result{http.StatusOK, "/apis/v1", &request.Cluster{Name: "abc"}}},
		"stripped, no trail":   {"/clusters/abc", result{http.StatusOK, "/", &request.Cluster{Name: "abc"}}},
		"stripped, slash only": {"/clusters/abc/", result{http.StatusOK, "/", &request.Cluster{Name: "abc"}}},
		"stripped, trailing":   {"/clusters/abc/apis/", result{http.StatusOK, "/apis/", &request.Cluster{Name: "abc"}}},
		"unknown":              {"/clusters/root:nope/apis", result{code: http.StatusForbidden}},
		"malformed":            {"/clusters/Bad!/apis", result{code: http.StatusForbidden}},
		"escaped slash":        {"/clusters/root%2Forg/apis", result{code: http.StatusForbidden}},
		"wildcard":             {"/clusters/*/apis", result{code: http.StatusForbidden}},
		"unavailable":          {"/clusters/root:broken/apis", result{code: http.StatusServiceUnavailable}},
		"invalid mount":        {"/clusters/root:badmount/apis", result{code: http.StatusServiceUnavailable}},
		// A pattern without the cluster wildcard expects a cluster all the same.
		"pattern without cluster": {"/nocluster/apis", result{code: http.StatusForbidden}},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			resolver, err := New(Options{Index: testIndex()})
			require.NoError(t, err)

			var got result
			capture := http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
				got.path = req.URL.Path
				got.cluster = request.ClusterFrom(req.Context())
			})
			mux := http.NewServeMux()
			mux.Handle("/clusters/{cluster}", resolver.StrippingHandler(capture))
			mux.Handle("/clusters/{cluster}/{trail...}", resolver.StrippingHandler(capture))
			mux.Handle("/keep/clusters/{cluster}/{trail...}", resolver.Handler(capture))
			mux.Handle("/nocluster/{trail...}", resolver.Handler(capture))

			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, cas.url, http.NoBody))
			got.code = rec.Code

			assert.Equal(t, cas.expected, got)
		})
	}
}
