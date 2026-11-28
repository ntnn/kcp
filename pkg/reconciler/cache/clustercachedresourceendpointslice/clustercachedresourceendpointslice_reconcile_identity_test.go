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

package clustercachedresourceendpointslice

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"

	"github.com/kcp-dev/kcp/pkg/identity"
)

func TestReconcileIdentity(t *testing.T) {
	t.Parallel()

	accepted := &identityv1alpha1.Pin{Anchor: []byte("anchor"), Generation: 1}
	next := &identityv1alpha1.Pin{Anchor: []byte("anchor"), Generation: 2}

	cases := map[string]struct {
		resourceHash string
		sliceHash    string
		slicePin     *identityv1alpha1.Pin
		acceptPin    *identityv1alpha1.Pin
		acceptErr    error

		wantAccepted bool
		wantErr      bool
		wantReason   string
		wantHash     string
		wantPin      *identityv1alpha1.Pin
	}{
		"a new slice pins the identity": {
			resourceHash: "hash",
			acceptPin:    accepted,
			wantAccepted: true,
			wantHash:     "hash",
			wantPin:      accepted,
		},
		"the pin moves on with the identity": {
			resourceHash: "hash",
			sliceHash:    "hash",
			slicePin:     accepted,
			acceptPin:    next,
			wantAccepted: true,
			wantHash:     "hash",
			wantPin:      next,
		},
		"a ClusterCachedResource without an identity is not served": {
			wantReason: identityv1alpha1.IdentityNotServedReason,
		},
		"a ClusterCachedResource with another identity than the accepted one is not served": {
			resourceHash: "other",
			sliceHash:    "hash",
			slicePin:     accepted,
			acceptPin:    next,
			wantReason:   identityv1alpha1.IdentityPinMismatchReason,
			wantHash:     "hash",
			wantPin:      accepted,
		},
		"S1: a ClusterCachedResource that is no member is not served": {
			resourceHash: "hash",
			acceptErr:    fmt.Errorf("no member: %w", identity.ErrNotMember),
			wantReason:   identityv1alpha1.IdentityNotServedReason,
		},
		"a ClusterCachedResource that needs the gate is not served": {
			resourceHash: "hash",
			acceptErr:    fmt.Errorf("joined by hash: %w", identity.ErrNeedsStatements),
			wantReason:   identityv1alpha1.IdentityNotServedReason,
		},
		"S10: an identity that does not extend the pin is not served, the pin stays": {
			resourceHash: "hash",
			sliceHash:    "hash",
			slicePin:     accepted,
			acceptErr:    fmt.Errorf("older: %w", identity.ErrPinned),
			wantReason:   identityv1alpha1.IdentityPinMismatchReason,
			wantHash:     "hash",
			wantPin:      accepted,
		},
		"an identity that cannot be resolved is not served and tried again": {
			resourceHash: "hash",
			sliceHash:    "hash",
			slicePin:     accepted,
			acceptErr:    identity.ErrNotSynced,
			wantErr:      true,
			wantReason:   identityv1alpha1.IdentityNotServedReason,
			wantHash:     "hash",
			wantPin:      accepted,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			resource := &cachev1alpha1.ClusterCachedResource{
				ObjectMeta: metav1.ObjectMeta{Name: "my-cr"},
				Status:     cachev1alpha1.ClusterCachedResourceStatus{IdentityHash: cas.resourceHash},
			}
			endpoints := &cachev1alpha1.ClusterCachedResourceEndpointSlice{
				Status: cachev1alpha1.ClusterCachedResourceEndpointSliceStatus{
					ClusterCachedResourceEndpoints: []cachev1alpha1.ClusterCachedResourceEndpoint{{URL: "https://shard"}},
					IdentityHash:                   cas.sliceHash,
					IdentityPin:                    cas.slicePin,
				},
			}
			c := &controller{
				acceptIdentity: func(checked *cachev1alpha1.ClusterCachedResource, current *identityv1alpha1.Pin) (*identityv1alpha1.Pin, error) {
					assert.Same(t, resource, checked)
					assert.Equal(t, cas.slicePin, current)
					return cas.acceptPin, cas.acceptErr
				},
			}

			accepted, err := c.reconcileIdentity(endpoints, resource, logicalcluster.NewPath("root:org:ws"))
			if cas.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, cas.wantAccepted, accepted)
			assert.Equal(t, cas.wantHash, endpoints.Status.IdentityHash)
			assert.Equal(t, cas.wantPin, endpoints.Status.IdentityPin)

			if cas.wantAccepted {
				assert.NotEmpty(t, endpoints.Status.ClusterCachedResourceEndpoints)
				assert.Nil(t, conditions.Get(endpoints, cachev1alpha1.ClusterCachedResourceValid), "the caller marks the condition true")
				return
			}
			assert.Empty(t, endpoints.Status.ClusterCachedResourceEndpoints, "the endpoints are dropped")
			condition := conditions.Get(endpoints, cachev1alpha1.ClusterCachedResourceValid)
			require.NotNil(t, condition)
			assert.Equal(t, corev1.ConditionFalse, condition.Status)
			assert.Equal(t, cas.wantReason, condition.Reason)
		})
	}
}

func TestReconcile_identity(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		acceptIdentity acceptIdentityFunc
		wantValid      bool
		wantHash       string
	}{
		"without the gate nothing is pinned": {
			wantValid: true,
		},
		"with the gate the identity is pinned": {
			acceptIdentity: func(*cachev1alpha1.ClusterCachedResource, *identityv1alpha1.Pin) (*identityv1alpha1.Pin, error) {
				return &identityv1alpha1.Pin{Anchor: []byte("anchor")}, nil
			},
			wantValid: true,
			wantHash:  "hash",
		},
		"with the gate a ClusterCachedResource that may not serve makes the slice invalid": {
			acceptIdentity: func(*cachev1alpha1.ClusterCachedResource, *identityv1alpha1.Pin) (*identityv1alpha1.Pin, error) {
				return nil, identity.ErrNotMember
			},
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			c := &controller{
				getClusterCachedResource: func(logicalcluster.Path, string) (*cachev1alpha1.ClusterCachedResource, error) {
					return &cachev1alpha1.ClusterCachedResource{
						ObjectMeta: metav1.ObjectMeta{Name: "my-cr"},
						Status:     cachev1alpha1.ClusterCachedResourceStatus{IdentityHash: "hash"},
					}, nil
				},
				// Stops the pass after the part under test.
				getAPIExport: func(logicalcluster.Path, string) (*apisv1alpha2.APIExport, error) {
					return nil, errors.New("stop")
				},
				acceptIdentity: cas.acceptIdentity,
			}
			endpoints := &cachev1alpha1.ClusterCachedResourceEndpointSlice{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "my-slice",
					Annotations: map[string]string{logicalcluster.AnnotationKey: "root:org:ws"},
				},
				Status: cachev1alpha1.ClusterCachedResourceEndpointSliceStatus{
					ClusterCachedResourceEndpoints: []cachev1alpha1.ClusterCachedResourceEndpoint{{URL: "https://shard"}},
				},
			}

			err := c.reconcile(t.Context(), endpoints)
			if cas.wantValid {
				require.Error(t, err, "the pass goes on to the APIExport")
			} else {
				require.NoError(t, err)
				assert.Empty(t, endpoints.Status.ClusterCachedResourceEndpoints)
			}
			assert.Equal(t, cas.wantValid, conditions.IsTrue(endpoints, cachev1alpha1.ClusterCachedResourceValid))
			assert.Equal(t, cas.wantHash, endpoints.Status.IdentityHash)
		})
	}
}
