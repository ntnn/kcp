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

package clustercachedresourceendpointslice

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"strconv"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	topologyv1alpha1 "github.com/kcp-dev/sdk/apis/topology/v1alpha1"
	"github.com/kcp-dev/sdk/identity"

	"github.com/kcp-dev/kcp/pkg/identity/holder"
)

func TestReconcile(t *testing.T) {
	t.Parallel()
	const workspacePath = "root:org:ws"
	tests := map[string]struct {
		keyMissing                       bool
		clusterCachedResourceMissing     bool
		partitionMissing                 bool
		clusterCachedResourceInternalErr bool
		listShardsError                  error
		errorReason                      string

		wantError                         bool
		wantVerifyFailure                 bool
		wantClusterCachedResourceValid    bool
		wantPartitionValid                bool
		wantClusterCachedResourceNotValid bool
		wantPartitionNotValid             bool

		sliceMutator                      func(slice *cachev1alpha1.ClusterCachedResourceEndpointSlice)
		expectedClusterCachedResourcePath string
	}{
		"ClusterCachedResourceValid set to false when ClusterCachedResource is missing": {
			clusterCachedResourceMissing:      true,
			errorReason:                       cachev1alpha1.ClusterCachedResourceNotFoundReason,
			wantClusterCachedResourceNotValid: true,
			expectedClusterCachedResourcePath: workspacePath,
		},
		"ClusterCachedResourceValid set to false if an internal error happens when fetching the ClusterCachedResource": {
			clusterCachedResourceInternalErr:  true,
			wantError:                         true,
			errorReason:                       cachev1alpha1.InternalErrorReason,
			wantClusterCachedResourceNotValid: true,
			expectedClusterCachedResourcePath: workspacePath,
		},
		"PartitionValid set to false when the Partition is missing": {
			partitionMissing:                  true,
			errorReason:                       cachev1alpha1.PartitionInvalidReferenceReason,
			wantPartitionNotValid:             true,
			expectedClusterCachedResourcePath: workspacePath,
		},
		"ClusterCachedResource lookup uses referenced path when provided": {
			sliceMutator: func(slice *cachev1alpha1.ClusterCachedResourceEndpointSlice) {
				slice.Spec.ClusterCachedResource.Path = "root:org:external"
			},
			expectedClusterCachedResourcePath: "root:org:external",
			wantClusterCachedResourceValid:    true,
			wantPartitionValid:                true,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var gotClusterCachedResourcePath string
			c := &controller{
				getClusterCachedResource: func(path logicalcluster.Path, name string) (*cachev1alpha1.ClusterCachedResource, error) {
					gotClusterCachedResourcePath = path.String()
					if tc.clusterCachedResourceMissing {
						return nil, apierrors.NewNotFound(cachev1alpha1.Resource("ClusterCachedResource"), name)
					} else if tc.clusterCachedResourceInternalErr {
						return nil, fmt.Errorf("internal error")
					} else {
						return &cachev1alpha1.ClusterCachedResource{
							ObjectMeta: metav1.ObjectMeta{
								Annotations: map[string]string{
									logicalcluster.AnnotationKey: "root:org:ws",
								},
								Name: "my-cr",
							},
						}, nil
					}
				},
				getAPIExport: func(path logicalcluster.Path, name string) (*apisv1alpha2.APIExport, error) {
					apiGroup := "cache.kcp.io"
					return &apisv1alpha2.APIExport{
						ObjectMeta: metav1.ObjectMeta{
							Annotations: map[string]string{
								logicalcluster.AnnotationKey: workspacePath,
							},
							Name: "my-export",
						},
						Spec: apisv1alpha2.APIExportSpec{
							Resources: []apisv1alpha2.ResourceSchema{
								{
									Storage: apisv1alpha2.ResourceSchemaStorage{
										Virtual: &apisv1alpha2.ResourceSchemaStorageVirtual{
											Reference: corev1.TypedLocalObjectReference{
												APIGroup: ptr.To(apiGroup),
												Kind:     "ClusterCachedResourceEndpointSlice",
												Name:     "my-slice",
											},
										},
									},
								},
							},
						},
					}, nil
				},
				getPartition: func(clusterName logicalcluster.Name, name string) (*topologyv1alpha1.Partition, error) {
					if tc.partitionMissing {
						return nil, apierrors.NewNotFound(topologyv1alpha1.Resource("Partition"), name)
					} else {
						return &topologyv1alpha1.Partition{
							ObjectMeta: metav1.ObjectMeta{
								Annotations: map[string]string{
									logicalcluster.AnnotationKey: "root:org:ws",
								},
								Name: "my-partition",
							},
							Spec: topologyv1alpha1.PartitionSpec{
								Selector: &metav1.LabelSelector{
									MatchLabels: map[string]string{
										"region": "Europe",
									},
								},
							},
						}, nil
					}
				},
			}

			clusterCachedResourceEndpointSlice := &cachev1alpha1.ClusterCachedResourceEndpointSlice{
				ObjectMeta: metav1.ObjectMeta{
					Annotations: map[string]string{
						logicalcluster.AnnotationKey: workspacePath,
					},
					Name: "my-slice",
				},
				Spec: cachev1alpha1.ClusterCachedResourceEndpointSliceSpec{
					ClusterCachedResource: cachev1alpha1.ClusterCachedResourceReference{
						Name: "my-cr",
					},
					APIExport: cachev1alpha1.ExportBindingReference{
						Name: "my-export",
					},
					Partition: "my-partition",
				},
			}
			if tc.sliceMutator != nil {
				tc.sliceMutator(clusterCachedResourceEndpointSlice)
			}
			err := c.reconcile(context.Background(), clusterCachedResourceEndpointSlice)
			if tc.wantError {
				require.Error(t, err, "expected an error")
			} else {
				require.NoError(t, err, "expected no error")
			}

			if tc.wantClusterCachedResourceNotValid {
				requireConditionMatches(t, clusterCachedResourceEndpointSlice,
					conditions.FalseCondition(
						cachev1alpha1.ClusterCachedResourceValid,
						tc.errorReason,
						conditionsv1alpha1.ConditionSeverityError,
						"",
					),
				)
			}

			if tc.wantPartitionNotValid {
				requireConditionMatches(t, clusterCachedResourceEndpointSlice,
					conditions.FalseCondition(
						cachev1alpha1.PartitionValid,
						tc.errorReason,
						conditionsv1alpha1.ConditionSeverityError,
						"",
					),
				)
			}

			if tc.wantClusterCachedResourceValid {
				requireConditionMatches(t, clusterCachedResourceEndpointSlice,
					conditions.TrueCondition(cachev1alpha1.ClusterCachedResourceValid),
				)
			}

			if tc.wantPartitionValid {
				requireConditionMatches(t, clusterCachedResourceEndpointSlice,
					conditions.TrueCondition(cachev1alpha1.PartitionValid),
				)
			}

			if tc.expectedClusterCachedResourcePath != "" {
				require.Equal(t, tc.expectedClusterCachedResourcePath, gotClusterCachedResourcePath, "unexpected cached resource lookup path")
			}
		})
	}
}

// requireConditionMatches looks for a condition matching c in g. LastTransitionTime and Message
// are not compared.
func requireConditionMatches(t *testing.T, g conditions.Getter, c *conditionsv1alpha1.Condition) {
	t.Helper()
	actual := conditions.Get(g, c.Type)
	require.NotNil(t, actual, "missing condition %q", c.Type)
	actual.LastTransitionTime = c.LastTransitionTime
	actual.Message = c.Message
	require.Empty(t, cmp.Diff(actual, c))
}

// S1: a slice gives no endpoints to a ClusterCachedResource that is no member of the
// identity it claims, whatever the status of that resource says.
func TestReconcile_identityMember(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		identityHash string
		gateOff      bool
		expected     corev1.ConditionStatus
		reason       string
	}{
		"gate off, nothing is verified": {
			identityHash: "claimed",
			gateOff:      true,
			expected:     corev1.ConditionTrue,
		},
		"no identity yet": {
			expected: corev1.ConditionFalse,
			reason:   identityv1alpha1.NotMemberReason,
		},
		"hash without holders that prove it": {
			identityHash: "claimed",
			expected:     corev1.ConditionFalse,
			reason:       identityv1alpha1.NotMemberReason,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			resource := &cachev1alpha1.ClusterCachedResource{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "my-cr",
					Annotations: map[string]string{logicalcluster.AnnotationKey: "provider"},
				},
			}
			resource.Status.IdentityHash = cas.identityHash
			c := &controller{
				getClusterCachedResource: func(logicalcluster.Path, string) (*cachev1alpha1.ClusterCachedResource, error) {
					return resource, nil
				},
				getAPIExport: func(_ logicalcluster.Path, name string) (*apisv1alpha2.APIExport, error) {
					return nil, apierrors.NewNotFound(apisv1alpha2.Resource("apiexports"), name)
				},
			}
			if !cas.gateOff {
				// A resolver without holders: nothing proves the hash in the status.
				c.identityResolver = identity.NewResolver(nil)
			}

			endpoints := &cachev1alpha1.ClusterCachedResourceEndpointSlice{
				ObjectMeta: metav1.ObjectMeta{
					Name:        "my-slice",
					Annotations: map[string]string{logicalcluster.AnnotationKey: "consumer"},
				},
			}
			endpoints.Spec.ClusterCachedResource.Name = "my-cr"
			endpoints.Status.ClusterCachedResourceEndpoints = []cachev1alpha1.ClusterCachedResourceEndpoint{{URL: "https://shard"}}

			require.NoError(t, c.reconcile(t.Context(), endpoints))
			condition := conditions.Get(endpoints, cachev1alpha1.ClusterCachedResourceValid)
			require.NotNil(t, condition)
			require.Equal(t, cas.expected, condition.Status)
			require.Equal(t, cas.reason, condition.Reason)
			require.Empty(t, endpoints.Status.ClusterCachedResourceEndpoints)
		})
	}
}

// signedLog returns the events of a log with count events that names the resource
// next to its owner. With removed the last event names the owner only.
func signedLog(t *testing.T, resource *cachev1alpha1.ClusterCachedResource, count int, removed bool) []identity.Event {
	t.Helper()
	owner := identity.HolderReference{Group: "cache.kcp.io", Resource: "clustercachedresources", Cluster: "owner", Name: "owner"}
	members := []identity.HolderReference{owner, holder.ForClusterCachedResource(resource).Reference()}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	nextPublic, next, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	inception, err := identity.Sign(identity.Event{Inception: &identity.Inception{
		Version:        identity.FormatVersion,
		Algorithm:      identity.AlgorithmEd25519SHA256,
		PublicKey:      public,
		NextKeyDigests: []string{identity.KeyDigest(nextPublic)},
		Members:        members,
	}}, private)
	require.NoError(t, err)
	events := []identity.Event{inception}

	for len(events) < count {
		previous, err := identity.Digest(events[len(events)-1])
		require.NoError(t, err)
		public, _ := next.Public().(ed25519.PublicKey)
		followingPublic, following, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		if removed && len(events) == count-1 {
			members = members[:1]
		}
		event, err := identity.Sign(identity.Event{Rotate: &identity.Rotate{
			Version:        identity.FormatVersion,
			Algorithm:      identity.AlgorithmEd25519SHA256,
			Sequence:       int64(len(events)),
			Previous:       previous,
			PublicKey:      public,
			NextKeyDigests: []string{identity.KeyDigest(followingPublic)},
			Members:        members,
		}}, next)
		require.NoError(t, err)
		events = append(events, event)
		next = following
	}
	return events
}

// S4, S11: a slice follows the log of the identity it accepted and nothing else.
func TestReconcile_identityPin(t *testing.T) {
	t.Parallel()

	resource := &cachev1alpha1.ClusterCachedResource{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "my-cr",
			Annotations: map[string]string{logicalcluster.AnnotationKey: "provider"},
		},
	}
	events := signedLog(t, resource, 4, true)
	hash, err := identity.Digest(events[0])
	require.NoError(t, err)
	resource.Status.IdentityHash = hash

	// stored is what the cache has of the resource; the test rolls it back and forth.
	stored := resource.DeepCopy()
	version := 0
	store := func(hash string, log []identity.Event) {
		version++
		stored = resource.DeepCopy()
		stored.ResourceVersion = strconv.Itoa(version)
		stored.Status.IdentityHash = hash
		stored.Status.Identity = &identityv1alpha1.HolderStatus{Log: identity.EventsToAPI(log)}
	}
	resolver := identity.NewResolver(nil)
	resolver.Register(func(string) ([]identity.Holder, error) {
		return []identity.Holder{holder.ForClusterCachedResource(stored)}, nil
	})
	c := &controller{
		identityResolver: resolver,
		getClusterCachedResource: func(logicalcluster.Path, string) (*cachev1alpha1.ClusterCachedResource, error) {
			return stored, nil
		},
		getAPIExport: func(_ logicalcluster.Path, name string) (*apisv1alpha2.APIExport, error) {
			return nil, apierrors.NewNotFound(apisv1alpha2.Resource("apiexports"), name)
		},
	}
	endpoints := &cachev1alpha1.ClusterCachedResourceEndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "my-slice",
			Annotations: map[string]string{logicalcluster.AnnotationKey: "consumer"},
		},
	}
	endpoints.Spec.ClusterCachedResource.Name = "my-cr"

	reconcile := func() (*identityv1alpha1.Pin, string) {
		require.NoError(t, c.reconcile(t.Context(), endpoints))
		return endpoints.Status.IdentityPin, conditions.GetReason(endpoints, cachev1alpha1.ClusterCachedResourceValid)
	}

	store(hash, events[:2])
	pin, reason := reconcile()
	require.NotNil(t, pin, "the slice pins the head of the log it first accepts")
	require.Equal(t, int64(1), pin.Sequence)
	require.Empty(t, reason)

	store(hash, events[:3])
	pin, reason = reconcile()
	require.Equal(t, int64(2), pin.Sequence, "a log that extends the pin advances it")
	require.Empty(t, reason)
	accepted := pin.DeepCopy()

	store(hash, events[:2])
	pin, reason = reconcile()
	require.Equal(t, accepted, pin, "a shorter log is refused and the pin stays")
	require.Equal(t, identityv1alpha1.PinRefusedReason, reason)
	require.Empty(t, endpoints.Status.ClusterCachedResourceEndpoints)

	// Another identity behind the same name: the resource was replaced.
	other := signedLog(t, resource, 1, false)
	otherHash, err := identity.Digest(other[0])
	require.NoError(t, err)
	store(otherHash, other)
	pin, reason = reconcile()
	require.Equal(t, accepted, pin, "another log is refused and the pin stays")
	require.Equal(t, identityv1alpha1.PinRefusedReason, reason)

	store(hash, events[:3])
	pin, reason = reconcile()
	require.Equal(t, accepted, pin, "the accepted log is followed again")
	require.Empty(t, reason)

	// A3: the resource is removed from the identity. The slice keeps following the
	// log, so that the log from before the removal is refused later.
	store(hash, events)
	pin, reason = reconcile()
	require.Equal(t, int64(3), pin.Sequence, "the pin moves on with the event that removes the resource")
	require.Equal(t, identityv1alpha1.NotMemberReason, reason)

	store(hash, events[:3])
	pin, reason = reconcile()
	require.Equal(t, int64(3), pin.Sequence)
	require.Equal(t, identityv1alpha1.PinRefusedReason, reason, "the log in which the resource is still a member is refused")
}
