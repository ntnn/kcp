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

	"k8s.io/apiserver/pkg/authorization/authorizer"

	"github.com/kcp-dev/virtual-workspace-framework/framework"
	virtualcontext "github.com/kcp-dev/virtual-workspace-framework/pkg/context"
	"github.com/kcp-dev/virtual-workspace-framework/pkg/rootapiserver"
)

// allowingVW is a VirtualWorkspace that allows every request.
type allowingVW struct {
	framework.VirtualWorkspace
}

func (allowingVW) Authorize(context.Context, authorizer.Attributes) (authorizer.Decision, string, error) {
	return authorizer.DecisionAllow, "", nil
}

func unclaimed(ctx context.Context) context.Context {
	return ctx
}

func claimedBy(name string) func(context.Context) context.Context {
	return func(ctx context.Context) context.Context {
		return virtualcontext.WithVirtualWorkspaceName(ctx, name)
	}
}

func TestVirtualWorkspaceAuthorizer_Authorize(t *testing.T) {
	t.Parallel()

	authz := NewVirtualWorkspaceAuthorizer(func() []rootapiserver.NamedVirtualWorkspace {
		return []rootapiserver.NamedVirtualWorkspace{{
			Name:             "known",
			VirtualWorkspace: allowingVW{},
		}}
	})

	cases := map[string]struct {
		claim    func(context.Context) context.Context
		expected authorizer.Decision
		wantErr  bool
	}{
		// A request no virtual workspace claimed must not be allowed here:
		// this is what turns an unmatched path into a 403.
		"unclaimed request": {
			claim:    unclaimed,
			expected: authorizer.DecisionNoOpinion,
		},
		"empty virtual workspace name": {
			claim:    claimedBy(""),
			expected: authorizer.DecisionNoOpinion,
		},
		"claimed by a known virtual workspace": {
			claim:    claimedBy("known"),
			expected: authorizer.DecisionAllow,
		},
		"claimed by an unknown virtual workspace": {
			claim:    claimedBy("unknown"),
			expected: authorizer.DecisionNoOpinion,
			wantErr:  true,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			decision, _, err := authz.Authorize(cas.claim(t.Context()), authorizer.AttributesRecord{})
			if cas.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, cas.expected, decision)
		})
	}
}
