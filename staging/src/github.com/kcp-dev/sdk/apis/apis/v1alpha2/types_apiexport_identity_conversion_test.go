/*
Copyright 2025 The kcp Authors.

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

package v1alpha2

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
)

func TestConvert_v1alpha2_APIExport_To_v1alpha1_APIExport_identity(t *testing.T) {
	t.Parallel()

	scheme := runtime.NewScheme()
	require.NoError(t, AddToScheme(scheme))
	require.NoError(t, apisv1alpha1.AddToScheme(scheme))

	statement := identityv1alpha1.Statement{
		Version:      1,
		Algorithm:    "ed25519-sha256",
		IdentityHash: "abc",
		Generation:   3,
		MasterKey:    []byte("master"),
		Members: []identityv1alpha1.HolderReference{{
			Group:    "apis.kcp.io",
			Resource: "apiexports",
			Cluster:  "cluster-a",
			Name:     "export",
		}},
		Signature: []byte("signature"),
	}
	secretRef := &corev1.SecretReference{
		Namespace: "kcp-system",
		Name:      "export",
	}

	cases := map[string]struct {
		export          APIExport
		wantAnnotations []string
	}{
		"secret reference only": {
			export: APIExport{
				Spec: APIExportSpec{
					Identity: &Identity{SecretRef: secretRef},
				},
			},
		},
		"identity fields v1alpha1 does not have": {
			export: APIExport{
				Spec: APIExportSpec{
					Identity: &Identity{
						SecretRef: secretRef,
						HolderSpec: identityv1alpha1.HolderSpec{
							Members:   statement.Members,
							Statement: &statement,
							Successor: &identityv1alpha1.Successor{
								Reference: statement.Members[0],
								KeyOffer: identityv1alpha1.KeyOffer{
									MasterKey:  []byte("next"),
									Generation: 4,
									Proof:      []byte("proof"),
								},
							},
						},
					},
				},
			},
			wantAnnotations: []string{IdentityAnnotation},
		},
		"joined by hash without a secret": {
			export: APIExport{
				Spec: APIExportSpec{
					Identity: &Identity{
						HolderSpec: identityv1alpha1.HolderSpec{Hash: "abc"},
					},
				},
			},
			wantAnnotations: []string{IdentityAnnotation},
		},
		"identity status": {
			export: APIExport{
				ObjectMeta: metav1.ObjectMeta{
					Annotations: map[string]string{"kept": "value"},
				},
				Status: APIExportStatus{
					IdentityHash: "abc",
					Identity: &identityv1alpha1.HolderStatus{
						Anchor:          []byte("anchor"),
						Chain:           []identityv1alpha1.Statement{statement},
						Current:         &statement,
						PossessionProof: &identityv1alpha1.PossessionProof{Signature: []byte("proof")},
						MembersDigest:   "digest",
					},
				},
			},
			wantAnnotations: []string{"kept", StatusIdentityAnnotation},
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			converted, err := scheme.ConvertToVersion(&cas.export, apisv1alpha1.SchemeGroupVersion)
			require.NoError(t, err)
			v1, ok := converted.(*apisv1alpha1.APIExport)
			require.True(t, ok)

			annotations := make([]string, 0, len(v1.Annotations))
			for key := range v1.Annotations {
				annotations = append(annotations, key)
			}
			assert.ElementsMatch(t, cas.wantAnnotations, annotations)
			if cas.export.Spec.Identity != nil {
				require.NotNil(t, v1.Spec.Identity)
				assert.Equal(t, cas.export.Spec.Identity.SecretRef, v1.Spec.Identity.SecretRef)
			}
			assert.Equal(t, cas.export.Status.IdentityHash, v1.Status.IdentityHash)

			back, err := scheme.ConvertToVersion(v1, SchemeGroupVersion)
			require.NoError(t, err)
			v2, ok := back.(*APIExport)
			require.True(t, ok)

			assert.Equal(t, cas.export.Spec.Identity, v2.Spec.Identity, "spec.identity must survive v1alpha1")
			assert.Equal(t, cas.export.Status.Identity, v2.Status.Identity, "status.identity must survive v1alpha1")
			assert.NotContains(t, v2.Annotations, IdentityAnnotation)
			assert.NotContains(t, v2.Annotations, StatusIdentityAnnotation)
		})
	}
}

func TestConvert_v1alpha1_APIExport_To_v1alpha2_APIExport_identity(t *testing.T) {
	t.Parallel()

	scheme := runtime.NewScheme()
	require.NoError(t, AddToScheme(scheme))
	require.NoError(t, apisv1alpha1.AddToScheme(scheme))

	cases := map[string]apisv1alpha1.APIExport{
		"spec annotation that is not JSON": {
			ObjectMeta: metav1.ObjectMeta{
				Annotations: map[string]string{IdentityAnnotation: "{"},
			},
		},
		"status annotation that is not JSON": {
			ObjectMeta: metav1.ObjectMeta{
				Annotations: map[string]string{StatusIdentityAnnotation: "{"},
			},
		},
	}

	for title, export := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			_, err := scheme.ConvertToVersion(&export, SchemeGroupVersion)
			require.Error(t, err)
		})
	}
}
