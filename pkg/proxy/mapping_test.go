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

package proxy


func Test_validateMappings(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		paths   []string
		wantErr bool
	}{
		{
			name:  "shards, a mapping with a cluster and one without",
			paths: []string{"/clusters/", "/services/org/clusters/{cluster}", "/services/plain"},
		},
		{
			name:    "path wildcard other than the cluster",
			paths:   []string{"/services/{name}"},
			wantErr: true,
		},
		{
			name:    "path wildcard next to the cluster",
			paths:   []string{"/services/{name}/clusters/{cluster}"},
			wantErr: true,
		},
		{
			name:    "cluster twice",
			paths:   []string{"/services/{cluster}/clusters/{cluster}"},
			wantErr: true,
		},
		{
			name:    "path wildcard for the rest of the path",
			paths:   []string{"/services/{rest...}"},
			wantErr: true,
		},
		{
			name:    "cluster that is not a whole path element",
			paths:   []string{"/services/org-{cluster}"},
			wantErr: true,
		},
		{
			name:    "no leading slash",
			paths:   []string{"services/org"},
			wantErr: true,
		},
		{
			name:    "path mapped twice",
			paths:   []string{"/services/org", "/services/org/"},
			wantErr: true,
		},
		{
			name:    "shards mapped with and without the slash",
			paths:   []string{"/clusters/", "/clusters"},
			wantErr: true,
		},
		{
			name:    "path below the shards",
			paths:   []string{"/clusters/abc"},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mappings := make([]types.PathMapping, 0, len(tc.paths))
			for _, path := range tc.paths {
				mappings = append(mappings, types.PathMapping{Path: path})
			}

			err := validateMappings(mappings)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)

			// What is valid must be routable.
			mapped := make([]mappedHandler, 0, len(mappings))
			for _, mapping := range mappings {
				mapped = append(mapped, mappedHandler{mapping: mapping, handler: http.NotFoundHandler()})
			}
			require.NotPanics(t, func() {
				newRouter(newTestIndex(), mapped, func(handler http.Handler) http.Handler { return handler })
			})
		})
	}
}
