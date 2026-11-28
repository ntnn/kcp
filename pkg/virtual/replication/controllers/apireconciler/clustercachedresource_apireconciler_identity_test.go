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

package apireconciler

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/virtual-workspace-framework/pkg/dynamic/apidefinition"
	dynamiccontext "github.com/kcp-dev/virtual-workspace-framework/pkg/dynamic/context"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/identity/holders"
)

// signedIdentity is a native identity with one ClusterCachedResource that has the master key
// and one that joined by hash and is not named.
type signedIdentity struct {
	hash          string
	owner, joiner *cachev1alpha1.ClusterCachedResource
	serving       *identity.Serving
}

func newSignedIdentity(t *testing.T, enabled bool) signedIdentity {
	t.Helper()

	master, err := identity.GenerateMasterKey()
	require.NoError(t, err)
	anchor := identity.PublicKey(master)
	hash := identity.NativeHash(anchor)

	newResource := func(cluster string) *cachev1alpha1.ClusterCachedResource {
		return &cachev1alpha1.ClusterCachedResource{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "sheriffs",
				Annotations: map[string]string{logicalcluster.AnnotationKey: cluster},
			},
			Status: cachev1alpha1.ClusterCachedResourceStatus{IdentityHash: hash},
		}
	}

	owner := newResource("owner")
	proof, err := identity.SignPossession(master, hash, holders.ClusterCachedResource{ClusterCachedResource: owner}.Reference())
	require.NoError(t, err)
	owner.Status.Identity = &identityv1alpha1.HolderStatus{
		Anchor:          anchor,
		PossessionProof: new(identity.PossessionProofToAPI(proof)),
	}

	joiner := newResource("joiner")
	joiner.Spec.Identity = &cachev1alpha1.Identity{HolderSpec: identityv1alpha1.HolderSpec{Hash: hash}}

	resolver := identity.NewResolver(nil)
	resolver.Register("clustercachedresources", func(identityHash string) ([]identity.Holder, error) {
		if identityHash != hash {
			return nil, nil
		}
		return []identity.Holder{
			holders.ClusterCachedResource{ClusterCachedResource: owner},
			holders.ClusterCachedResource{ClusterCachedResource: joiner},
		}, nil
	})

	return signedIdentity{
		hash:    hash,
		owner:   owner,
		joiner:  joiner,
		serving: identity.NewServing(resolver, func() bool { return enabled }),
	}
}

func TestCheckIdentityWith(t *testing.T) {
	t.Parallel()

	legacy := &cachev1alpha1.ClusterCachedResource{
		ObjectMeta: metav1.ObjectMeta{Name: "sheriffs"},
		Status:     cachev1alpha1.ClusterCachedResourceStatus{IdentityHash: "legacy"},
	}

	cases := map[string]struct {
		enabled  bool
		resource func(signedIdentity) *cachev1alpha1.ClusterCachedResource
		status   func(signedIdentity, *identityv1alpha1.Pin) cachev1alpha1.ClusterCachedResourceEndpointSliceStatus
		expected error
	}{
		"gate off: a legacy ClusterCachedResource is served": {
			resource: func(signedIdentity) *cachev1alpha1.ClusterCachedResource { return legacy },
		},
		"gate off: a ClusterCachedResource that joined by hash is not served": {
			resource: func(signed signedIdentity) *cachev1alpha1.ClusterCachedResource { return signed.joiner },
			expected: identity.ErrNeedsStatements,
		},
		"gate off: a ClusterCachedResource with a native identity is not served": {
			resource: func(signed signedIdentity) *cachev1alpha1.ClusterCachedResource { return signed.owner },
			expected: identity.ErrNeedsStatements,
		},
		"the holder of the master key is served through a slice without a pin": {
			enabled:  true,
			resource: func(signed signedIdentity) *cachev1alpha1.ClusterCachedResource { return signed.owner },
		},
		"the holder of the master key is served through a slice with its pin": {
			enabled:  true,
			resource: func(signed signedIdentity) *cachev1alpha1.ClusterCachedResource { return signed.owner },
			status: func(signed signedIdentity, pin *identityv1alpha1.Pin) cachev1alpha1.ClusterCachedResourceEndpointSliceStatus {
				return cachev1alpha1.ClusterCachedResourceEndpointSliceStatus{IdentityHash: signed.hash, IdentityPin: pin}
			},
		},
		"S1: a ClusterCachedResource that joined by hash and is not named is not served": {
			enabled:  true,
			resource: func(signed signedIdentity) *cachev1alpha1.ClusterCachedResource { return signed.joiner },
			expected: identity.ErrNotMember,
		},
		"a slice that accepted another identity does not serve": {
			enabled:  true,
			resource: func(signed signedIdentity) *cachev1alpha1.ClusterCachedResource { return signed.owner },
			status: func(signedIdentity, *identityv1alpha1.Pin) cachev1alpha1.ClusterCachedResourceEndpointSliceStatus {
				return cachev1alpha1.ClusterCachedResourceEndpointSliceStatus{IdentityHash: "accepted"}
			},
			expected: identity.ErrPinned,
		},
		"S10: a slice whose pin is ahead of the identity does not serve": {
			enabled:  true,
			resource: func(signed signedIdentity) *cachev1alpha1.ClusterCachedResource { return signed.owner },
			status: func(signed signedIdentity, pin *identityv1alpha1.Pin) cachev1alpha1.ClusterCachedResourceEndpointSliceStatus {
				ahead := pin.DeepCopy()
				ahead.Generation++
				return cachev1alpha1.ClusterCachedResourceEndpointSliceStatus{IdentityHash: signed.hash, IdentityPin: ahead}
			},
			expected: identity.ErrPinned,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			signed := newSignedIdentity(t, cas.enabled)
			endpointSlice := &cachev1alpha1.ClusterCachedResourceEndpointSlice{}
			if cas.status != nil {
				pin, err := signed.serving.Pin(signed.hash, nil)
				require.NoError(t, err)
				endpointSlice.Status = cas.status(signed, new(identity.PinToAPI(*pin)))
			}

			err := checkIdentityWith(signed.serving)(endpointSlice, cas.resource(signed))
			if cas.expected == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, cas.expected)
		})
	}
}

// A slice that served before stops serving when its ClusterCachedResource may not be served any more.
func TestReconcile_identity(t *testing.T) {
	t.Parallel()

	const apiDomainKey = dynamiccontext.APIDomainKey("provider/sheriffs")

	cases := map[string]struct {
		conditions  conditionsv1alpha1.Conditions
		identityErr error
		wantErr     bool
		wantServed  bool
	}{
		"a slice that is not valid stops serving": {
			conditions: conditionsv1alpha1.Conditions{
				{Type: cachev1alpha1.ClusterCachedResourceValid, Status: corev1.ConditionFalse},
				{Type: cachev1alpha1.APIExportValid, Status: corev1.ConditionTrue},
			},
		},
		"S1: a ClusterCachedResource that is no member stops being served": {
			identityErr: fmt.Errorf("no member: %w", identity.ErrNotMember),
		},
		"a ClusterCachedResource that needs the gate stops being served": {
			identityErr: fmt.Errorf("joined by hash: %w", identity.ErrNeedsStatements),
		},
		"S10: an identity that does not extend the pin stops being served": {
			identityErr: fmt.Errorf("older: %w", identity.ErrPinned),
		},
		"an identity that cannot be resolved stops being served and is tried again": {
			identityErr: identity.ErrNotSynced,
			wantErr:     true,
		},
		"a ClusterCachedResource that may be served goes on to its APIExport": {
			wantErr:    true,
			wantServed: true,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			resource := &cachev1alpha1.ClusterCachedResource{ObjectMeta: metav1.ObjectMeta{Name: "sheriffs"}}
			endpointSlice := &cachev1alpha1.ClusterCachedResourceEndpointSlice{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "sheriffs",
					Annotations: map[string]string{logicalcluster.AnnotationKey: "provider"},
				},
				Status: cachev1alpha1.ClusterCachedResourceEndpointSliceStatus{
					Conditions: conditionsv1alpha1.Conditions{
						{Type: cachev1alpha1.ClusterCachedResourceValid, Status: corev1.ConditionTrue},
						{Type: cachev1alpha1.APIExportValid, Status: corev1.ConditionTrue},
					},
				},
			}
			if cas.conditions != nil {
				endpointSlice.Status.Conditions = cas.conditions
			}

			c := &APIReconciler{
				apiSets: map[dynamiccontext.APIDomainKey]apidefinition.APIDefinitionSet{
					apiDomainKey: {},
				},
				getClusterCachedResourceByPath: func(logicalcluster.Path, string) (*cachev1alpha1.ClusterCachedResource, error) {
					return resource, nil
				},
				checkIdentity: func(checkedSlice *cachev1alpha1.ClusterCachedResourceEndpointSlice, checked *cachev1alpha1.ClusterCachedResource) error {
					assert.Same(t, endpointSlice, checkedSlice)
					assert.Same(t, resource, checked)
					return cas.identityErr
				},
				// Stops the pass after the part under test.
				getAPIExportByPath: func(_ logicalcluster.Path, name string) (*apisv1alpha2.APIExport, error) {
					return nil, apierrors.NewNotFound(apisv1alpha2.Resource("apiexports"), name)
				},
			}

			err := c.reconcile(t.Context(), endpointSlice, apiDomainKey)
			if cas.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			_, served := c.apiSets[apiDomainKey]
			assert.Equal(t, cas.wantServed, served)
		})
	}
}
