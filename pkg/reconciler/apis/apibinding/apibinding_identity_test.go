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

package apibinding

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
)

// S1: an APIExport that claims an identity without being a member is not bound.
func TestReconcileBinding_identityMember(t *testing.T) {
	t.Parallel()

	failure := errors.New("indexer failed")

	cases := map[string]struct {
		isIdentityMember func(*apisv1alpha2.APIExport) (bool, error)
		wantReason       string
		wantError        bool
	}{
		"an APIExport that is no member of its identity is not bound": {
			isIdentityMember: func(*apisv1alpha2.APIExport) (bool, error) {
				return false, nil
			},
			wantReason: identityv1alpha1.NotMemberReason,
		},
		"an identity that cannot be resolved binds nothing": {
			isIdentityMember: func(*apisv1alpha2.APIExport) (bool, error) {
				return false, failure
			},
			wantReason: apisv1alpha2.InternalErrorReason,
			wantError:  true,
		},
		"an APIExport that is a member is bound": {
			isIdentityMember: func(*apisv1alpha2.APIExport) (bool, error) {
				return true, nil
			},
		},
		"without the gate the hash in the status is all there is": {},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			export := &apisv1alpha2.APIExport{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "some-export",
					Annotations: map[string]string{logicalcluster.AnnotationKey: "org-some-workspace"},
				},
				Spec: apisv1alpha2.APIExportSpec{
					Resources: []apisv1alpha2.ResourceSchema{{
						Name:    "widgets",
						Group:   "kcp.io",
						Schema:  "today.widgets.kcp.io",
						Storage: apisv1alpha2.ResourceSchemaStorage{CRD: &apisv1alpha2.ResourceSchemaStorageCRD{}},
					}},
				},
				Status: apisv1alpha2.APIExportStatus{IdentityHash: "claimed"},
			}
			apiResourceSchema := &apisv1alpha1.APIResourceSchema{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "today.widgets.kcp.io",
					UID:         "todaywidgetsuid",
					Annotations: map[string]string{logicalcluster.AnnotationKey: "org-some-workspace"},
				},
				Spec: apisv1alpha1.APIResourceSchemaSpec{
					Group: "kcp.io",
					Names: apiextensionsv1.CustomResourceDefinitionNames{
						Plural:   "widgets",
						Singular: "widget",
						Kind:     "Widget",
						ListKind: "WidgetList",
					},
					Scope: "Namespace",
				},
			}
			binding := newBindingBuilder().
				WithCondition(&conditionsv1alpha1.Condition{
					Type:   apisv1alpha2.InitialBindingCompleted,
					Status: corev1.ConditionFalse,
				}).
				WithClusterName("org:ws").
				WithName("my-binding").
				WithExportReference(logicalcluster.NewPath("org:some-workspace"), "some-export").
				WithPhase(apisv1alpha2.APIBindingPhaseBinding).
				Build()

			c := &controller{
				isIdentityMember: cas.isIdentityMember,
				listAPIBindings: func(logicalcluster.Name) ([]*apisv1alpha2.APIBinding, error) {
					return nil, nil
				},
				getAPIExportByPath: func(logicalcluster.Path, string) (*apisv1alpha2.APIExport, error) {
					return export, nil
				},
				getAPIResourceSchema: func(logicalcluster.Name, string) (*apisv1alpha1.APIResourceSchema, error) {
					return apiResourceSchema, nil
				},
				getCRD: func(_ logicalcluster.Name, name string) (*apiextensionsv1.CustomResourceDefinition, error) {
					return nil, apierrors.NewNotFound(schema.GroupResource{}, name)
				},
				listCRDs: func(logicalcluster.Name) ([]*apiextensionsv1.CustomResourceDefinition, error) {
					return nil, nil
				},
				createCRD: func(_ context.Context, _ logicalcluster.Path, crd *apiextensionsv1.CustomResourceDefinition) (*apiextensionsv1.CustomResourceDefinition, error) {
					return crd, nil
				},
				getLogicalCluster: func(clusterName logicalcluster.Name) (*corev1alpha1.LogicalCluster, error) {
					return nil, apierrors.NewNotFound(schema.GroupResource{}, clusterName.String())
				},
				updateLogicalCluster: func(context.Context, *corev1alpha1.LogicalCluster) error {
					return nil
				},
				deletedCRDTracker: &lockedStringSet{},
			}

			_, err := c.reconcile(t.Context(), binding)
			if cas.wantError {
				require.ErrorIs(t, err, failure)
			}

			if cas.wantReason == "" {
				assert.Equal(t, "org-some-workspace", binding.Status.APIExportClusterName, "the binding goes on to bind the APIExport")
				assert.NotEqual(t, identityv1alpha1.NotMemberReason, conditions.GetReason(binding, apisv1alpha2.APIExportValid))
				return
			}
			requireConditionMatches(t, binding, &conditionsv1alpha1.Condition{
				Type:     apisv1alpha2.APIExportValid,
				Status:   corev1.ConditionFalse,
				Severity: conditionsv1alpha1.ConditionSeverityError,
				Reason:   cas.wantReason,
			})
			assert.Empty(t, binding.Status.BoundResources, "nothing is bound under an identity the APIExport does not serve")
			assert.Empty(t, binding.Status.APIExportClusterName)
		})
	}
}
