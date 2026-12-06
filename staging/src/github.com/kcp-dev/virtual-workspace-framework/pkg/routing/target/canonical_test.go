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
)

func TestIsCanonical(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		url      string
		expected bool
	}{
		"root":            {"/", true},
		"plain":           {"/clusters/abc/apis", true},
		"trailing slash":  {"/clusters/abc/", true},
		"escaped slash":   {"/clusters/root%2Forg/apis", true},
		"empty element":   {"/clusters//abc", false},
		"current element": {"/clusters/./abc", false},
		"parent element":  {"/clusters/abc/../def", false},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, cas.url, http.NoBody)
			assert.Equal(t, cas.expected, IsCanonical(req))
		})
	}
}
