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

package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	genericapiserver "k8s.io/apiserver/pkg/server"

	virtualcontext "github.com/kcp-dev/virtual-workspace-framework/pkg/context"
)

func unclaimed(ctx context.Context) context.Context {
	return ctx
}

func claimedBy(name string) func(context.Context) context.Context {
	return func(ctx context.Context) context.Context {
		return virtualcontext.WithVirtualWorkspaceName(ctx, name)
	}
}

func TestVirtualWorkspace_Register(t *testing.T) {
	t.Parallel()

	vw := &VirtualWorkspace{
		HandlerFactory: func(genericapiserver.CompletedConfig) (http.Handler, error) {
			return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}), nil
		},
	}
	registered, err := vw.Register("mine", genericapiserver.CompletedConfig{}, genericapiserver.NewEmptyDelegate())
	require.NoError(t, err)
	handler := registered.UnprotectedHandler()
	require.NotNil(t, handler)

	cases := map[string]struct {
		claim    func(context.Context) context.Context
		expected int
	}{
		"claimed by this virtual workspace":    {claimedBy("mine"), http.StatusOK},
		"claimed by another virtual workspace": {claimedBy("other"), http.StatusNotFound},
		// An unclaimed request that got past authorization must not be served.
		"unclaimed request": {unclaimed, http.StatusNotFound},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequestWithContext(cas.claim(t.Context()), http.MethodGet, "/apis", http.NoBody))

			assert.Equal(t, cas.expected, rec.Code)
		})
	}
}
