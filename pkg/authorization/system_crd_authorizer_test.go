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

package authorization

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"

	"github.com/kcp-dev/logicalcluster/v3"
)

// S2: the status of a holder of an identity carries its hash and its log.
// No user writes it, whatever RBAC grants.
func TestSystemCRDAuthorizer(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		group       string
		resource    string
		subresource string
		expected    authorizer.Decision
	}{
		"apiexport status": {
			group:       "apis.kcp.io",
			resource:    "apiexports",
			subresource: "status",
			expected:    authorizer.DecisionDeny,
		},
		"apibinding status": {
			group:       "apis.kcp.io",
			resource:    "apibindings",
			subresource: "status",
			expected:    authorizer.DecisionDeny,
		},
		"clustercachedresource status": {
			group:       "cache.kcp.io",
			resource:    "clustercachedresources",
			subresource: "status",
			expected:    authorizer.DecisionDeny,
		},
		"clustercachedresource": {
			group:    "cache.kcp.io",
			resource: "clustercachedresources",
			expected: authorizer.DecisionAllow,
		},
		"status of another resource of the cache group": {
			group:       "cache.kcp.io",
			resource:    "clustercachedresourceendpointslices",
			subresource: "status",
			expected:    authorizer.DecisionAllow,
		},
		"apiexport": {
			group:    "apis.kcp.io",
			resource: "apiexports",
			expected: authorizer.DecisionAllow,
		},
		"status of a resource of another group": {
			group:       "example.com",
			resource:    "clustercachedresources",
			subresource: "status",
			expected:    authorizer.DecisionAllow,
		},
	}

	delegate := authorizer.AuthorizerFunc(func(context.Context, authorizer.Attributes) (authorizer.Decision, string, error) {
		return authorizer.DecisionAllow, "", nil
	})

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			ctx := genericapirequest.WithCluster(t.Context(), genericapirequest.Cluster{Name: logicalcluster.Name("workspace")})
			decision, _, err := NewSystemCRDAuthorizer(delegate).Authorize(ctx, authorizer.AttributesRecord{
				User:            &user.DefaultInfo{Name: "workspace-admin"},
				Verb:            "update",
				APIGroup:        cas.group,
				Resource:        cas.resource,
				Subresource:     cas.subresource,
				ResourceRequest: true,
			})
			require.NoError(t, err)
			assert.Equal(t, cas.expected, decision)
		})
	}
}
