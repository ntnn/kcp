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

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
)

func TestConvert_v1alpha2_APIBinding_To_v1alpha1_APIBinding_identityPin(t *testing.T) {
	t.Parallel()

	scheme := runtime.NewScheme()
	require.NoError(t, AddToScheme(scheme))
	require.NoError(t, apisv1alpha1.AddToScheme(scheme))

	bound := func(resource string, pin *identityv1alpha1.Pin) BoundAPIResource {
		return BoundAPIResource{
			Group:    "wildwest.dev",
			Resource: resource,
			Schema: BoundAPIResourceSchema{
				Name:         "today." + resource + ".wildwest.dev",
				UID:          "uid-" + resource,
				IdentityHash: "abc",
			},
			IdentityPin: pin,
		}
	}
	pin := &identityv1alpha1.Pin{
		Anchor:          []byte("anchor"),
		ChainLength:     1,
		LastTransition:  "transition",
		Generation:      4,
		Statement:       "statement",
		RecoveryCounter: 2,
	}

	cases := map[string]struct {
		binding        APIBinding
		wantAnnotation bool
	}{
		"no bound resource": {
			binding: APIBinding{},
		},
		"bound resource without a pin": {
			binding: APIBinding{
				Status: APIBindingStatus{
					BoundResources: []BoundAPIResource{bound("cowboys", nil)},
				},
			},
		},
		"pins of some bound resources": {
			binding: APIBinding{
				ObjectMeta: metav1.ObjectMeta{
					Annotations: map[string]string{"kept": "value"},
				},
				Status: APIBindingStatus{
					BoundResources: []BoundAPIResource{
						bound("cowboys", pin),
						bound("sheriffs", nil),
						bound("horses", &identityv1alpha1.Pin{Anchor: []byte("other"), Generation: 1}),
					},
				},
			},
			wantAnnotation: true,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			converted, err := scheme.ConvertToVersion(&cas.binding, apisv1alpha1.SchemeGroupVersion)
			require.NoError(t, err)
			v1, ok := converted.(*apisv1alpha1.APIBinding)
			require.True(t, ok)
			_, annotated := v1.Annotations[StatusIdentityPinsAnnotation]
			assert.Equal(t, cas.wantAnnotation, annotated)

			back, err := scheme.ConvertToVersion(v1, SchemeGroupVersion)
			require.NoError(t, err)
			v2, ok := back.(*APIBinding)
			require.True(t, ok)

			assert.Equal(t, cas.binding.Status.BoundResources, v2.Status.BoundResources, "the pins must survive v1alpha1")
			assert.NotContains(t, v2.Annotations, StatusIdentityPinsAnnotation)
		})
	}
}

func TestConvert_v1alpha1_APIBinding_To_v1alpha2_APIBinding_identityPin(t *testing.T) {
	t.Parallel()

	scheme := runtime.NewScheme()
	require.NoError(t, AddToScheme(scheme))
	require.NoError(t, apisv1alpha1.AddToScheme(scheme))

	t.Run("annotation that is not JSON", func(t *testing.T) {
		t.Parallel()

		binding := &apisv1alpha1.APIBinding{
			ObjectMeta: metav1.ObjectMeta{
				Annotations: map[string]string{StatusIdentityPinsAnnotation: "{"},
			},
		}
		_, err := scheme.ConvertToVersion(binding, SchemeGroupVersion)
		require.Error(t, err)
	})

	t.Run("pin for a resource that is not bound is dropped", func(t *testing.T) {
		t.Parallel()

		binding := &apisv1alpha1.APIBinding{
			ObjectMeta: metav1.ObjectMeta{
				Annotations: map[string]string{
					StatusIdentityPinsAnnotation: `[{"group":"wildwest.dev","resource":"cowboys","pin":{"anchor":"YQ==","generation":9}}]`,
				},
			},
		}
		converted, err := scheme.ConvertToVersion(binding, SchemeGroupVersion)
		require.NoError(t, err)
		v2, ok := converted.(*APIBinding)
		require.True(t, ok)
		assert.Empty(t, v2.Status.BoundResources)
		assert.NotContains(t, v2.Annotations, StatusIdentityPinsAnnotation)
	})
}
