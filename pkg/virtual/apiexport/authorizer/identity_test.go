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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/endpoints/request"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	dynamiccontext "github.com/kcp-dev/virtual-workspace-framework/pkg/dynamic/context"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/identity/holders"
)

// An APIExport that may not serve its identity gets at nothing through its virtual workspace.
func TestBoundAPIAuthorizer_identity(t *testing.T) {
	t.Parallel()

	export := &apisv1alpha2.APIExport{
		ObjectMeta: metav1.ObjectMeta{Name: "bar"},
		Status:     apisv1alpha2.APIExportStatus{IdentityHash: "hash"},
	}
	boundSheriffs := &authorizer.AttributesRecord{
		User:            &user.DefaultInfo{},
		APIGroup:        "wildwest.dev",
		Resource:        "sheriffs",
		ResourceRequest: true,
	}

	cases := map[string]struct {
		cluster     request.Cluster
		attr        authorizer.Attributes
		identityErr error
		expected    authorizer.Decision
	}{
		"bound resource of an export that may serve": {
			cluster:  request.Cluster{Name: "consumer"},
			attr:     boundSheriffs,
			expected: authorizer.DecisionAllow,
		},
		"bound resource of an export that is no member": {
			cluster:     request.Cluster{Name: "consumer"},
			attr:        boundSheriffs,
			identityErr: identity.ErrNotMember,
			expected:    authorizer.DecisionDeny,
		},
		"wildcard request of an export that is no member": {
			cluster:     request.Cluster{Wildcard: true},
			attr:        boundSheriffs,
			identityErr: identity.ErrNotMember,
			expected:    authorizer.DecisionDeny,
		},
		"wildcard request of an export whose identity cannot be resolved": {
			cluster:     request.Cluster{Wildcard: true},
			attr:        boundSheriffs,
			identityErr: identity.ErrNotSynced,
			expected:    authorizer.DecisionDeny,
		},
		"wildcard request of an export that may serve": {
			cluster:  request.Cluster{Wildcard: true},
			attr:     boundSheriffs,
			expected: authorizer.DecisionAllow,
		},
		"non-resource request of an export that is no member": {
			cluster:     request.Cluster{Name: "consumer"},
			attr:        &authorizer.AttributesRecord{User: &user.DefaultInfo{}},
			identityErr: identity.ErrNotMember,
			expected:    authorizer.DecisionDeny,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			ctx := request.WithCluster(context.Background(), cas.cluster)
			ctx = dynamiccontext.WithAPIDomainKey(ctx, "provider/bar")
			auth := &boundAPIAuthorizer{
				getAPIExport: func(string, string) (*apisv1alpha2.APIExport, error) {
					return export, nil
				},
				getAPIBindingByExport: func(string, string, string) (*apisv1alpha2.APIBinding, error) {
					return &apisv1alpha2.APIBinding{
						Status: apisv1alpha2.APIBindingStatus{
							BoundResources: []apisv1alpha2.BoundAPIResource{{
								Group:    "wildwest.dev",
								Resource: "sheriffs",
							}},
						},
					}, nil
				},
				checkIdentity: func(checked *apisv1alpha2.APIExport) error {
					assert.Same(t, export, checked)
					return cas.identityErr
				},
				delegate: authorizer.AuthorizerFunc(func(context.Context, authorizer.Attributes) (authorizer.Decision, string, error) {
					return authorizer.DecisionAllow, "", nil
				}),
			}

			decision, _, err := auth.Authorize(ctx, cas.attr)
			require.NoError(t, err)
			assert.Equal(t, cas.expected, decision)
		})
	}
}

// signedIdentity is a native identity with one APIExport that has the master key
// and one that only carries what someone with write access to the cache server can write:
// the identity hash and a true IdentityValid condition.
type signedIdentity struct {
	hash             string
	member, impostor *apisv1alpha2.APIExport
	serving          *identity.Serving
}

func newSignedIdentity(t *testing.T, enabled bool) signedIdentity {
	t.Helper()

	master, err := identity.GenerateMasterKey()
	require.NoError(t, err)
	anchor := identity.PublicKey(master)
	hash := identity.NativeHash(anchor)

	newExport := func(cluster string) *apisv1alpha2.APIExport {
		return &apisv1alpha2.APIExport{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "claimed",
				Annotations: map[string]string{logicalcluster.AnnotationKey: cluster},
			},
			Status: apisv1alpha2.APIExportStatus{
				IdentityHash: hash,
				Conditions: conditionsv1alpha1.Conditions{{
					Type:   apisv1alpha2.APIExportIdentityValid,
					Status: corev1.ConditionTrue,
				}},
			},
		}
	}

	member := newExport("owner")
	proof, err := identity.SignPossession(master, hash, holders.APIExport{APIExport: member}.Reference())
	require.NoError(t, err)
	member.Status.Identity = &identityv1alpha1.HolderStatus{
		Anchor:          anchor,
		PossessionProof: new(identity.PossessionProofToAPI(proof)),
	}

	impostor := newExport("intruder")
	impostor.Spec.MaximalPermissionPolicy = &apisv1alpha2.MaximalPermissionPolicy{
		Local: &apisv1alpha2.LocalAPIExportPolicy{},
	}

	resolver := identity.NewResolver(nil)
	resolver.Register("apiexports", func(identityHash string) ([]identity.Holder, error) {
		if identityHash != hash {
			return nil, nil
		}
		return []identity.Holder{
			holders.APIExport{APIExport: member},
			holders.APIExport{APIExport: impostor},
		}, nil
	})

	return signedIdentity{
		hash:     hash,
		member:   member,
		impostor: impostor,
		serving:  identity.NewServing(resolver, func() bool { return enabled }),
	}
}

// S16: an APIExport with the identity hash and a true IdentityValid condition, but without a proof,
// must not tighten the maximal permission policy of the identity, and must not stand in for its holders.
func TestMaximalPermissionPolicyAuthorizer_identity(t *testing.T) {
	t.Parallel()

	attr := &authorizer.AttributesRecord{
		User:     &user.DefaultInfo{},
		APIGroup: "claimedGroup",
		Resource: "claimedResource",
	}

	authorize := func(t *testing.T, signed signedIdentity, candidates ...*apisv1alpha2.APIExport) (authorizer.Decision, string) {
		t.Helper()

		claiming := &apisv1alpha2.APIExport{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "claiming",
				Annotations: map[string]string{logicalcluster.AnnotationKey: "claimer"},
			},
			Spec: apisv1alpha2.APIExportSpec{
				PermissionClaims: []apisv1alpha2.PermissionClaim{{
					GroupResource: apisv1alpha2.GroupResource{
						Group:    "claimedGroup",
						Resource: "claimedResource",
					},
					IdentityHash: signed.hash,
				}},
			},
		}
		auth := &maximalPermissionAuthorizer{
			getAPIExport: func(string, string) (*apisv1alpha2.APIExport, error) {
				return claiming, nil
			},
			getAPIExportsByIdentity: func(string) ([]*apisv1alpha2.APIExport, error) {
				return candidates, nil
			},
			// The policy of whoever is asked denies: only the impostor has one.
			newDeepSARAuthorizer: func(logicalcluster.Name) (authorizer.Authorizer, error) {
				return authorizer.AuthorizerFunc(func(context.Context, authorizer.Attributes) (authorizer.Decision, string, error) {
					return authorizer.DecisionDeny, "denied by the policy", nil
				}), nil
			},
			servesIdentity: servesIdentityWith(signed.serving),
		}

		ctx := dynamiccontext.WithAPIDomainKey(context.Background(), "claimer/claiming")
		decision, reason, err := auth.Authorize(ctx, attr)
		require.NoError(t, err)
		return decision, reason
	}

	t.Run("with signed statements the policy of an export without a proof is ignored", func(t *testing.T) {
		t.Parallel()

		signed := newSignedIdentity(t, true)
		decision, reason := authorize(t, signed, signed.member, signed.impostor)
		assert.Equal(t, authorizer.DecisionAllow, decision, reason)
	})

	t.Run("with signed statements an export without a proof does not stand in for the holders", func(t *testing.T) {
		t.Parallel()

		signed := newSignedIdentity(t, true)
		decision, reason := authorize(t, signed, signed.impostor)
		assert.Equal(t, authorizer.DecisionDeny, decision)
		assert.Contains(t, reason, "no API export with valid identity found")
	})

	t.Run("with signed statements a false condition does not take a holder with a proof out", func(t *testing.T) {
		t.Parallel()

		signed := newSignedIdentity(t, true)
		signed.member.Status.Conditions[0].Status = corev1.ConditionFalse
		decision, reason := authorize(t, signed, signed.member)
		assert.Equal(t, authorizer.DecisionAllow, decision, reason)
	})

	t.Run("without signed statements a native identity is not served at all", func(t *testing.T) {
		t.Parallel()

		signed := newSignedIdentity(t, false)
		decision, _ := authorize(t, signed, signed.member)
		assert.Equal(t, authorizer.DecisionDeny, decision)
	})

	t.Run("without signed statements the condition decides, as before", func(t *testing.T) {
		t.Parallel()

		signed := newSignedIdentity(t, false)
		decision, reason := authorize(t, signed, signed.impostor)
		assert.Equal(t, authorizer.DecisionNoOpinion, decision)
		assert.Contains(t, reason, "denied by the policy", "the policy of the export is applied because its condition says so")
	})
}
