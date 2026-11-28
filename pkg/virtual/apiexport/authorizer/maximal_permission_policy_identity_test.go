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

package authorizer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/client-go/tools/cache"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	dynamiccontext "github.com/kcp-dev/virtual-workspace-framework/pkg/dynamic/context"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/identity/holder"
	"github.com/kcp-dev/kcp/pkg/indexers"
)

// policyExport returns an APIExport with a maximal permission policy in the workspace cluster.
func policyExport(cluster string) *apisv1alpha2.APIExport {
	return &apisv1alpha2.APIExport{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "cowboys",
			Annotations: map[string]string{logicalcluster.AnnotationKey: cluster},
		},
		Spec: apisv1alpha2.APIExportSpec{
			MaximalPermissionPolicy: &apisv1alpha2.MaximalPermissionPolicy{Local: &apisv1alpha2.LocalAPIExportPolicy{}},
		},
	}
}

// With the KeyEventIdentities feature gate the maximal permission policies that count are
// those of the members of the claimed identity, as the verified log names them.
func TestMaximalPermissionPolicyAuthorizer_keyEventIdentities(t *testing.T) {
	t.Parallel()

	owner := policyExport("owner")
	member := policyExport("member")
	// S1, S21: the attacker claims the public hash, copies the public log and says
	// of itself that its identity is valid. Its policy would deny everything.
	attacker := policyExport("attacker")

	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	next, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	inception, err := identity.Sign(identity.Event{Inception: &identity.Inception{
		Version:        identity.FormatVersion,
		Algorithm:      identity.AlgorithmEd25519SHA256,
		PublicKey:      public,
		NextKeyDigests: []string{identity.KeyDigest(next)},
		Members: []identity.HolderReference{
			holder.ForAPIExport(owner).Reference(),
			holder.ForAPIExport(member).Reference(),
		},
	}}, private)
	require.NoError(t, err)
	hash, err := identity.Digest(inception)
	require.NoError(t, err)
	log := &identityv1alpha1.HolderStatus{Log: identity.EventsToAPI([]identity.Event{inception})}

	for _, export := range []*apisv1alpha2.APIExport{owner, member, attacker} {
		export.Status.IdentityHash = hash
		export.Status.Identity = log.DeepCopy()
	}
	conditions.MarkTrue(attacker, apisv1alpha2.APIExportIdentityValid)

	claimer := &apisv1alpha2.APIExport{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "claimer",
			Annotations: map[string]string{logicalcluster.AnnotationKey: "claimer"},
		},
		Spec: apisv1alpha2.APIExportSpec{
			PermissionClaims: []apisv1alpha2.PermissionClaim{{
				GroupResource: apisv1alpha2.GroupResource{
					Group:    "wildwest.dev",
					Resource: "cowboys",
				},
				IdentityHash: hash,
			}},
		},
	}

	cases := map[string]struct {
		holders  []*apisv1alpha2.APIExport
		denying  string
		expected authorizer.Decision
		asked    []string
	}{
		"the policy of an export that is no member is not asked": {
			holders:  []*apisv1alpha2.APIExport{owner, attacker},
			denying:  "attacker",
			expected: authorizer.DecisionAllow,
			asked:    []string{"owner"},
		},
		"the policies of all members must grant": {
			holders:  []*apisv1alpha2.APIExport{owner, member, attacker},
			denying:  "owner",
			expected: authorizer.DecisionNoOpinion,
			asked:    []string{"member", "owner"},
		},
		"all members grant": {
			holders:  []*apisv1alpha2.APIExport{owner, member, attacker},
			expected: authorizer.DecisionAllow,
			asked:    []string{"member", "owner"},
		},
		"without a member the request is denied": {
			holders:  []*apisv1alpha2.APIExport{attacker},
			expected: authorizer.DecisionDeny,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			indexer := cache.NewIndexer(
				func(obj any) (string, error) {
					export, _ := obj.(*apisv1alpha2.APIExport)
					return logicalcluster.From(export).String() + "/" + export.Name, nil
				},
				cache.Indexers{indexers.APIExportByIdentity: indexers.IndexAPIExportByIdentity},
			)
			for _, export := range cas.holders {
				require.NoError(t, indexer.Add(export))
			}
			resolver := identity.NewResolver(nil)
			resolver.Register(holder.APIExports(indexer))

			var asked []string
			auth := &maximalPermissionAuthorizer{
				getAPIExport: func(string, string) (*apisv1alpha2.APIExport, error) {
					return claimer, nil
				},
				getAPIExportsByIdentity: func(identityHash string) ([]*apisv1alpha2.APIExport, error) {
					return indexers.ByIndex[*apisv1alpha2.APIExport](indexer, indexers.APIExportByIdentity, identityHash)
				},
				getIdentityMembers: memberFilter(resolver),
				newDeepSARAuthorizer: func(clusterName logicalcluster.Name) (authorizer.Authorizer, error) {
					return authorizer.AuthorizerFunc(func(context.Context, authorizer.Attributes) (authorizer.Decision, string, error) {
						asked = append(asked, clusterName.String())
						if clusterName.String() == cas.denying {
							return authorizer.DecisionDeny, "access denied", nil
						}
						return authorizer.DecisionAllow, "", nil
					}), nil
				},
			}

			ctx := dynamiccontext.WithAPIDomainKey(t.Context(), "claimer/claimer")
			decision, _, err := auth.Authorize(ctx, &authorizer.AttributesRecord{
				User:     &user.DefaultInfo{},
				APIGroup: "wildwest.dev",
				Resource: "cowboys",
			})
			require.NoError(t, err)
			assert.Equal(t, cas.expected, decision)
			if cas.expected == authorizer.DecisionAllow {
				assert.Equal(t, cas.asked, asked)
			}
			assert.NotContains(t, asked, "attacker", "the policy of an export that is no member is never asked")
		})
	}
}
