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

package indexers

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
)

func TestIndexClusterCachedResourceByIdentity(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		obj      any
		expected []string
		wantErr  bool
	}{
		"resource with an identity hash": {
			obj: &cachev1alpha1.ClusterCachedResource{
				Status: cachev1alpha1.ClusterCachedResourceStatus{IdentityHash: "abc"},
			},
			expected: []string{"abc"},
		},
		"resource without an identity hash": {
			obj:      &cachev1alpha1.ClusterCachedResource{},
			expected: []string{},
		},
		"object of another kind": {
			obj:      &apisv1alpha2.APIExport{},
			expected: []string{},
			wantErr:  true,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			keys, err := IndexClusterCachedResourceByIdentity(cas.obj)
			if cas.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, cas.expected, keys)
		})
	}
}
