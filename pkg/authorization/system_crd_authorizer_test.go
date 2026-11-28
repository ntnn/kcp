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
)

func TestSystemCRDAuthorizer_Authorize(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		group, resource, subresource string
		expected                     authorizer.Decision
	}{
		"apibinding status":                     {"apis.kcp.io", "apibindings", "status", authorizer.DecisionDeny},
		"apiexport status":                      {"apis.kcp.io", "apiexports", "status", authorizer.DecisionDeny},
		"apiexport":                             {"apis.kcp.io", "apiexports", "", authorizer.DecisionAllow},
		"S2: clustercachedresource status":      {"cache.kcp.io", "clustercachedresources", "status", authorizer.DecisionDeny},
		"clustercachedresource":                 {"cache.kcp.io", "clustercachedresources", "", authorizer.DecisionAllow},
		"status of another cache resource":      {"cache.kcp.io", "clustercachedresourceendpointslices", "status", authorizer.DecisionAllow},
		"status of a resource of another group": {"wildwest.dev", "clustercachedresources", "status", authorizer.DecisionAllow},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			delegate := authorizer.AuthorizerFunc(func(context.Context, authorizer.Attributes) (authorizer.Decision, string, error) {
				return authorizer.DecisionAllow, "delegate", nil
			})
			ctx := genericapirequest.WithCluster(context.Background(), genericapirequest.Cluster{Name: "cluster-a"})

			decision, _, err := NewSystemCRDAuthorizer(delegate).Authorize(ctx, &authorizer.AttributesRecord{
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
