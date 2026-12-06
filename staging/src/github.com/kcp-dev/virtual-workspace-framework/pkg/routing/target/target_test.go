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
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"k8s.io/apiserver/pkg/endpoints/request"

	"github.com/kcp-dev/logicalcluster/v3"
)

func TestParse(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		segment  string
		expected Target
	}{
		"empty":                  {"", Target{}},
		"wildcard":               {"*", Target{Kind: KindWildcard}},
		"name":                   {"abc", Target{Kind: KindName, Name: "abc", Path: logicalcluster.NewPath("abc")}},
		"system name":            {"system:admin", Target{Kind: KindName, Name: "system:admin", Path: logicalcluster.NewPath("system:admin")}},
		"path":                   {"root:org", Target{Kind: KindPath, Path: logicalcluster.NewPath("root:org")}},
		"invalid characters":     {"Bad!", Target{}},
		"invalid system name":    {"system:Bad!", Target{}},
		"wildcard in a path":     {"root:*", Target{}},
		"slash":                  {"root/org", Target{}},
		"trailing separator":     {"root:", Target{}},
		"leading separator":      {":root", Target{}},
		"surrounding whitespace": {" abc ", Target{}},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, cas.expected, Parse(cas.segment))
		})
	}
}

func TestTarget_Cluster(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		segment  string
		expected request.Cluster
		ok       bool
	}{
		"wildcard": {"*", request.Cluster{Wildcard: true}, true},
		"name":     {"abc", request.Cluster{Name: "abc"}, true},
		"system":   {"system:admin", request.Cluster{Name: "system:admin"}, true},
		"path":     {"root:org", request.Cluster{}, false},
		"invalid":  {"Bad!", request.Cluster{}, false},
		"empty":    {"", request.Cluster{}, false},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			cluster, ok := Parse(cas.segment).Cluster()
			assert.Equal(t, cas.ok, ok)
			assert.Equal(t, cas.expected, cluster)
		})
	}
}

// TestParseThroughServeMux pins down what a declared {cluster} pattern hands
// to Parse, since the mux and not this package takes the segment from the path.
func TestParseThroughServeMux(t *testing.T) {
	t.Parallel()

	type result struct {
		matched bool
		kind    Kind
		segment string
		trail   string
	}

	cases := map[string]struct {
		url      string
		code     int
		expected result
	}{
		"no cluster prefix":            {"/apis/v1", http.StatusOK, result{}},
		"bare prefix":                  {"/clusters", http.StatusOK, result{}},
		"empty segment":                {"/clusters/", http.StatusOK, result{}},
		"name":                         {"/clusters/abc", http.StatusOK, result{matched: true, kind: KindName, segment: "abc"}},
		"name with trail":              {"/clusters/abc/apis/v1", http.StatusOK, result{matched: true, kind: KindName, segment: "abc", trail: "apis/v1"}},
		"wildcard":                     {"/clusters/*/apis/v1", http.StatusOK, result{matched: true, kind: KindWildcard, segment: "*", trail: "apis/v1"}},
		"path":                         {"/clusters/root:org/apis/v1", http.StatusOK, result{matched: true, kind: KindPath, segment: "root:org", trail: "apis/v1"}},
		"second prefix stays in trail": {"/clusters/abc/clusters/def/apis", http.StatusOK, result{matched: true, kind: KindName, segment: "abc", trail: "clusters/def/apis"}},
		"escaped slash is invalid":     {"/clusters/root%2Forg/apis", http.StatusOK, result{matched: true, kind: KindInvalid, segment: "root/org", trail: "apis"}},
		"non-canonical is redirected":  {"/clusters//abc/apis", http.StatusTemporaryRedirect, result{}},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			var got result
			handler := http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
				segment := req.PathValue("cluster")
				got = result{
					matched: true,
					kind:    Parse(segment).Kind,
					segment: segment,
					trail:   req.PathValue("trail"),
				}
			})
			mux := http.NewServeMux()
			mux.Handle("/", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			mux.Handle("/clusters/{cluster}", handler)
			mux.Handle("/clusters/{cluster}/{trail...}", handler)

			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, cas.url, http.NoBody))

			require.Equal(t, cas.code, rec.Code)
			assert.Equal(t, cas.expected, got)
		})
	}
}
