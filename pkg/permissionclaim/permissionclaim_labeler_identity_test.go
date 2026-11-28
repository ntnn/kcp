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

package permissionclaim

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	"github.com/kcp-dev/sdk/apis/apis/v1alpha2/permissionclaims"

	"github.com/kcp-dev/kcp/pkg/identity"
)

// S1: the claims of an APIExport that may not serve its identity are not honoured.
func TestLabeler_LabelsFor_identity(t *testing.T) {
	t.Parallel()

	secrets := schema.GroupResource{Resource: "secrets"}
	claim := apisv1alpha2.PermissionClaim{
		GroupResource: apisv1alpha2.GroupResource{Resource: secrets.Resource},
		Verbs:         []string{"*"},
	}
	newExport := func(identityHash string) *apisv1alpha2.APIExport {
		return &apisv1alpha2.APIExport{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "claimer",
				Annotations: map[string]string{logicalcluster.AnnotationKey: "provider"},
			},
			Spec:   apisv1alpha2.APIExportSpec{PermissionClaims: []apisv1alpha2.PermissionClaim{claim}},
			Status: apisv1alpha2.APIExportStatus{IdentityHash: identityHash},
		}
	}
	binding := &apisv1alpha2.APIBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "claimer",
			Annotations: map[string]string{logicalcluster.AnnotationKey: "consumer"},
		},
		Spec: apisv1alpha2.APIBindingSpec{
			Reference: apisv1alpha2.BindingReference{
				Export: &apisv1alpha2.ExportBindingReference{
					Path: "root:provider",
					Name: "claimer",
				},
			},
			PermissionClaims: []apisv1alpha2.AcceptablePermissionClaim{{
				ScopedPermissionClaim: apisv1alpha2.ScopedPermissionClaim{
					PermissionClaim: claim,
					Selector:        apisv1alpha2.PermissionClaimSelector{MatchAll: true},
				},
				State: apisv1alpha2.ClaimAccepted,
			}},
		},
	}
	key, value, err := permissionclaims.ToLabelKeyAndValue("provider", "claimer", claim)
	require.NoError(t, err)

	cases := map[string]struct {
		identityHash string
		identityErr  error
		want         map[string]string
	}{
		"export that may serve its identity":              {"hash", nil, map[string]string{key: value}},
		"export that is no member of its identity":        {"hash", identity.ErrNotMember, map[string]string{}},
		"export whose identity cannot be resolved":        {"hash", identity.ErrNotSynced, map[string]string{}},
		"export that needs statements on a shard without": {"hash", identity.ErrNeedsStatements, map[string]string{}},
		"export without an identity yet":                  {"", identity.ErrNotMember, map[string]string{key: value}},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			export := newExport(cas.identityHash)
			labeler := &Labeler{
				listAPIBindingsAcceptingClaimedGroupResource: func(logicalcluster.Name, schema.GroupResource) ([]*apisv1alpha2.APIBinding, error) {
					return []*apisv1alpha2.APIBinding{binding}, nil
				},
				getAPIBinding: func(logicalcluster.Name, string) (*apisv1alpha2.APIBinding, error) { return binding, nil },
				getAPIExport:  func(logicalcluster.Path, string) (*apisv1alpha2.APIExport, error) { return export, nil },
				checkIdentity: func(checked *apisv1alpha2.APIExport) error {
					assert.Same(t, export, checked)
					return cas.identityErr
				},
			}

			got, err := labeler.LabelsFor(t.Context(), "consumer", secrets, "db-credentials", nil)
			require.NoError(t, err)
			assert.Equal(t, cas.want, got)
		})
	}
}
