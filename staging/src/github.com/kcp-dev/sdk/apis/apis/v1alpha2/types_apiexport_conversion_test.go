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

	"github.com/google/go-cmp/cmp"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"

	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
)

func TestConvertV1Alpha2APIExports(t *testing.T) {
	t.Parallel()
	testcases := []APIExport{
		{
			Spec: APIExportSpec{},
		},
		{
			Spec: APIExportSpec{
				Resources: []ResourceSchema{{
					Group:  "bar",
					Name:   "foo",
					Schema: "v1.foo.bar",
					Storage: ResourceSchemaStorage{
						CRD: &ResourceSchemaStorageCRD{},
					},
				}},
			},
		},
		{
			Spec: APIExportSpec{
				Resources: []ResourceSchema{{
					Group:  "bar",
					Name:   "foo",
					Schema: "v1.foo.bar",
					Storage: ResourceSchemaStorage{
						CRD: &ResourceSchemaStorageCRD{},
					},
				}, {
					Group:  "bar",
					Name:   "baz",
					Schema: "v1.baz.bar",
					Storage: ResourceSchemaStorage{
						CRD: &ResourceSchemaStorageCRD{},
					},
				}},
			},
		},
		{
			Spec: APIExportSpec{
				Resources: []ResourceSchema{{
					Group:  "bar",
					Name:   "foo",
					Schema: "v1.foo.bar",
					Storage: ResourceSchemaStorage{
						CRD: &ResourceSchemaStorageCRD{},
					},
				}},
			},
		},
		{
			Spec: APIExportSpec{
				Resources: []ResourceSchema{{
					Group:  "bar",
					Name:   "foo",
					Schema: "v1.foo.bar",
					Storage: ResourceSchemaStorage{
						CRD: &ResourceSchemaStorageCRD{},
					},
				}},
				PermissionClaims: []PermissionClaim{{
					GroupResource: GroupResource{
						Resource: "configmaps",
					},
					Verbs: []string{"get"},
				}},
			},
		},
		{
			Spec: APIExportSpec{
				Resources: []ResourceSchema{{
					Group:  "bar",
					Name:   "foo",
					Schema: "v1.foo.bar",
					Storage: ResourceSchemaStorage{
						Virtual: &ResourceSchemaStorageVirtual{
							Reference: corev1.TypedLocalObjectReference{
								APIGroup: ptr.To("example.com"),
								Kind:     "MyEndpointSlice",
								Name:     "my-virtual-resource",
							},
						},
					},
				}},
				PermissionClaims: []PermissionClaim{{
					GroupResource: GroupResource{
						Resource: "configmaps",
					},
					Verbs: []string{"get"},
				}},
			},
		},
		// Test case with DefaultSelector on PermissionClaim
		{
			Spec: APIExportSpec{
				Resources: []ResourceSchema{{
					Group:  "bar",
					Name:   "foo",
					Schema: "v1.foo.bar",
					Storage: ResourceSchemaStorage{
						CRD: &ResourceSchemaStorageCRD{},
					},
				}},
				PermissionClaims: []PermissionClaim{{
					GroupResource: GroupResource{
						Resource: "configmaps",
					},
					Verbs: []string{"get", "list"},
					DefaultSelector: &PermissionClaimSelector{
						LabelSelector: metav1.LabelSelector{
							MatchLabels: map[string]string{
								"platform-mesh.io/enabled": "true",
							},
						},
					},
				}},
			},
		},
		{
			Spec: APIExportSpec{
				Identity: &Identity{
					SecretRef: &corev1.SecretReference{
						Namespace: "kcp-system",
						Name:      "identity",
					},
					HolderSpec: identityv1alpha1.HolderSpec{
						Hash: "7a1dd6999f417957321ee0239c54756426cbd183c1b006f9de3c4a75e8422dd7",
						Members: []identityv1alpha1.HolderReference{{
							Group:    "apis.kcp.io",
							Resource: "apiexports",
							Cluster:  "abc123",
							Name:     "other",
						}},
						Successor: &identityv1alpha1.Successor{
							Holder: identityv1alpha1.HolderReference{
								Group:    "apis.kcp.io",
								Resource: "apiexports",
								Cluster:  "abc123",
								Name:     "other",
							},
							KeyDigest: "34f0dfb4a7276a175c6842c59ee1e3f23c33a02589c380d2a4fe21a94c20943b",
						},
						RevokeSharedSecret: true,
						Recovery: []identityv1alpha1.Event{{
							Recovery: &identityv1alpha1.RecoveryEvent{
								Version:        1,
								Algorithm:      "ed25519-sha256",
								Sequence:       2,
								Previous:       "3244b704e74ad3730d90507f465229ed9f674ace63e14f45d2e657ee6266fc7c",
								NextKeyDigests: []string{"34f0dfb4a7276a175c6842c59ee1e3f23c33a02589c380d2a4fe21a94c20943b"},
							},
						}},
					},
				},
			},
			Status: APIExportStatus{
				IdentityHash: "7a1dd6999f417957321ee0239c54756426cbd183c1b006f9de3c4a75e8422dd7",
				Identity: &identityv1alpha1.HolderStatus{
					Log: []identityv1alpha1.Event{{
						Inception: &identityv1alpha1.InceptionEvent{
							Version:         1,
							Algorithm:       "ed25519-sha256",
							PublicKey:       []byte{1, 2, 3},
							NextKeyDigests:  []string{"34f0dfb4a7276a175c6842c59ee1e3f23c33a02589c380d2a4fe21a94c20943b"},
							SharedMemberKey: []byte{4, 5, 6},
						},
						Signature: []byte{7, 8, 9},
					}},
					Fork: []identityv1alpha1.Event{{
						Rotate: &identityv1alpha1.RotateEvent{
							Version:        1,
							Algorithm:      "ed25519-sha256",
							Sequence:       1,
							Previous:       "7a1dd6999f417957321ee0239c54756426cbd183c1b006f9de3c4a75e8422dd7",
							PublicKey:      []byte{1, 2, 3},
							NextKeyDigests: []string{"34f0dfb4a7276a175c6842c59ee1e3f23c33a02589c380d2a4fe21a94c20943b"},
							Seals: []identityv1alpha1.Seal{{
								Type:         identityv1alpha1.SealCertification,
								IdentityHash: "7a1dd6999f417957321ee0239c54756426cbd183c1b006f9de3c4a75e8422dd7",
								Digest:       "3244b704e74ad3730d90507f465229ed9f674ace63e14f45d2e657ee6266fc7c",
							}},
						},
						Signature: []byte{7, 8, 9},
					}},
					SharedMemberProof:  &identityv1alpha1.SharedMemberProof{Signature: []byte{1}},
					SuccessorKeyDigest: "34f0dfb4a7276a175c6842c59ee1e3f23c33a02589c380d2a4fe21a94c20943b",
					LogStatus:          identityv1alpha1.LogStatusUnverified,
				},
			},
		},
	}

	scheme := runtime.NewScheme()
	if err := AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := apisv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	for _, testcase := range testcases {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			v1, err := scheme.ConvertToVersion(&testcase, apisv1alpha1.SchemeGroupVersion)
			if err != nil {
				t.Fatalf("Failed to convert v1alpha2 to v1alpha1: %v", err)
			}

			v2, err := scheme.ConvertToVersion(v1, SchemeGroupVersion)
			if err != nil {
				t.Fatalf("Failed to convert v1alpha1 back to v1alpha2: %v", err)
			}

			// Drop annotation we know this object will have from v1alpha1 -> v1alpha2 conversion.
			v2.GetObjectKind().SetGroupVersionKind(testcase.GroupVersionKind())
			v2obj := v2.(*APIExport)
			delete(v2obj.Annotations, PermissionClaimsV1Alpha1Annotation)
			if len(v2obj.Annotations) == 0 {
				v2obj.Annotations = nil
			}

			if changes := cmp.Diff(&testcase, v2obj); changes != "" {
				t.Fatalf("unexpected diff:\n%s", changes)
			}
		})
	}
}

func TestConvertV1Alpha1APIExports(t *testing.T) {
	t.Parallel()
	testcases := []apisv1alpha1.APIExport{
		{
			Spec: apisv1alpha1.APIExportSpec{},
		},
		{
			Spec: apisv1alpha1.APIExportSpec{
				LatestResourceSchemas: []string{
					"v1.foo.org",
					"v1.bar.org",
				},
			},
		},
		{
			Spec: apisv1alpha1.APIExportSpec{
				LatestResourceSchemas: []string{
					"v1.foo.org",
					"v1.bar.org",
				},
				PermissionClaims: []apisv1alpha1.PermissionClaim{{
					GroupResource: apisv1alpha1.GroupResource{
						Resource: "configmaps",
					},
					All: true,
				}},
			},
		},
		{
			Spec: apisv1alpha1.APIExportSpec{
				Identity: &apisv1alpha1.Identity{
					SecretRef: &corev1.SecretReference{
						Namespace: "kcp-system",
						Name:      "identity",
					},
					HolderSpec: identityv1alpha1.HolderSpec{
						Hash: "7a1dd6999f417957321ee0239c54756426cbd183c1b006f9de3c4a75e8422dd7",
						Members: []identityv1alpha1.HolderReference{{
							Group:    "apis.kcp.io",
							Resource: "apiexports",
							Cluster:  "abc123",
							Name:     "other",
						}},
						Successor: &identityv1alpha1.Successor{
							Holder: identityv1alpha1.HolderReference{
								Group:    "apis.kcp.io",
								Resource: "apiexports",
								Cluster:  "abc123",
								Name:     "other",
							},
							KeyDigest: "34f0dfb4a7276a175c6842c59ee1e3f23c33a02589c380d2a4fe21a94c20943b",
						},
						RevokeSharedSecret: true,
						Recovery: []identityv1alpha1.Event{{
							Recovery: &identityv1alpha1.RecoveryEvent{
								Version:        1,
								Algorithm:      "ed25519-sha256",
								Sequence:       2,
								Previous:       "3244b704e74ad3730d90507f465229ed9f674ace63e14f45d2e657ee6266fc7c",
								NextKeyDigests: []string{"34f0dfb4a7276a175c6842c59ee1e3f23c33a02589c380d2a4fe21a94c20943b"},
							},
						}},
					},
				},
			},
			Status: apisv1alpha1.APIExportStatus{
				IdentityHash: "7a1dd6999f417957321ee0239c54756426cbd183c1b006f9de3c4a75e8422dd7",
				Identity: &identityv1alpha1.HolderStatus{
					Log: []identityv1alpha1.Event{{
						Inception: &identityv1alpha1.InceptionEvent{
							Version:         1,
							Algorithm:       "ed25519-sha256",
							PublicKey:       []byte{1, 2, 3},
							NextKeyDigests:  []string{"34f0dfb4a7276a175c6842c59ee1e3f23c33a02589c380d2a4fe21a94c20943b"},
							SharedMemberKey: []byte{4, 5, 6},
						},
						Signature: []byte{7, 8, 9},
					}},
					Fork: []identityv1alpha1.Event{{
						Rotate: &identityv1alpha1.RotateEvent{
							Version:        1,
							Algorithm:      "ed25519-sha256",
							Sequence:       1,
							Previous:       "7a1dd6999f417957321ee0239c54756426cbd183c1b006f9de3c4a75e8422dd7",
							PublicKey:      []byte{1, 2, 3},
							NextKeyDigests: []string{"34f0dfb4a7276a175c6842c59ee1e3f23c33a02589c380d2a4fe21a94c20943b"},
							Seals: []identityv1alpha1.Seal{{
								Type:         identityv1alpha1.SealCertification,
								IdentityHash: "7a1dd6999f417957321ee0239c54756426cbd183c1b006f9de3c4a75e8422dd7",
								Digest:       "3244b704e74ad3730d90507f465229ed9f674ace63e14f45d2e657ee6266fc7c",
							}},
						},
						Signature: []byte{7, 8, 9},
					}},
					SharedMemberProof:  &identityv1alpha1.SharedMemberProof{Signature: []byte{1}},
					SuccessorKeyDigest: "34f0dfb4a7276a175c6842c59ee1e3f23c33a02589c380d2a4fe21a94c20943b",
					LogStatus:          identityv1alpha1.LogStatusUnverified,
				},
			},
		},
	}

	scheme := runtime.NewScheme()
	if err := AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := apisv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	for _, testcase := range testcases {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			v2, err := scheme.ConvertToVersion(&testcase, SchemeGroupVersion)
			if err != nil {
				t.Fatalf("Failed to convert v1alpha2 to v1alpha1: %v", err)
			}

			v1, err := scheme.ConvertToVersion(v2, apisv1alpha1.SchemeGroupVersion)
			if err != nil {
				t.Fatalf("Failed to convert v1alpha1 back to v1alpha2: %v", err)
			}

			v1.GetObjectKind().SetGroupVersionKind(testcase.GroupVersionKind())

			if changes := cmp.Diff(&testcase, v1); changes != "" {
				t.Fatalf("unexpected diff:\n%s", changes)
			}
		})
	}
}
