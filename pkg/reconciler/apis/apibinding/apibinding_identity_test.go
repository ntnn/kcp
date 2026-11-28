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
	"crypto/ed25519"
	"crypto/rand"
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

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/identity/holder"
)

// identityLog is the log of an identity the test extends and forks.
type identityLog struct {
	hash   string
	next   ed25519.PrivateKey
	events []identity.Event
}

// newIdentityLog starts a log that names the export.
func newIdentityLog(t *testing.T, export *apisv1alpha2.APIExport) *identityLog {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	nextPublic, next, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	inception, err := identity.Sign(identity.Event{Inception: &identity.Inception{
		Version:        identity.FormatVersion,
		Algorithm:      identity.AlgorithmEd25519SHA256,
		PublicKey:      public,
		NextKeyDigests: []string{identity.KeyDigest(nextPublic)},
		Members:        []identity.HolderReference{holder.ForAPIExport(export).Reference()},
	}}, private)
	require.NoError(t, err)
	hash, err := identity.Digest(inception)
	require.NoError(t, err)
	return &identityLog{
		hash:   hash,
		next:   next,
		events: []identity.Event{inception},
	}
}

// rotate appends a rotate event that names the export.
func (l *identityLog) rotate(t *testing.T, export *apisv1alpha2.APIExport) {
	t.Helper()
	previous, err := identity.Digest(l.events[len(l.events)-1])
	require.NoError(t, err)
	public, _ := l.next.Public().(ed25519.PublicKey)
	followingPublic, following, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	event, err := identity.Sign(identity.Event{Rotate: &identity.Rotate{
		Version:        identity.FormatVersion,
		Algorithm:      identity.AlgorithmEd25519SHA256,
		Sequence:       int64(len(l.events)),
		Previous:       previous,
		PublicKey:      public,
		NextKeyDigests: []string{identity.KeyDigest(followingPublic)},
		Members:        []identity.HolderReference{holder.ForAPIExport(export).Reference()},
	}}, l.next)
	require.NoError(t, err)
	l.events = append(l.events, event)
	l.next = following
}

// resolution verifies the first count events of the log as the export stores them.
func (l *identityLog) resolution(export *apisv1alpha2.APIExport, count int) identity.Resolution {
	stored := export.DeepCopy()
	stored.Status.IdentityHash = l.hash
	stored.Status.Identity = &identityv1alpha1.HolderStatus{Log: identity.EventsToAPI(l.events[:count])}
	return identity.ResolveHolders(l.hash, []identity.Holder{holder.ForAPIExport(stored)}, identity.Platform{})
}

func TestNextIdentityPin(t *testing.T) {
	t.Parallel()

	export := &apisv1alpha2.APIExport{ObjectMeta: metav1.ObjectMeta{
		Name:        "some-export",
		Annotations: map[string]string{logicalcluster.AnnotationKey: "org-some-workspace"},
	}}
	log := newIdentityLog(t, export)
	log.rotate(t, export)
	log.rotate(t, export)
	other := newIdentityLog(t, export)

	pinAt := func(count int) *identityv1alpha1.Pin {
		pin := identity.PinToAPI(identity.PinOf(log.resolution(export, count).State))
		return &pin
	}
	unlogged := identity.Resolution{Unlogged: true}

	cases := map[string]struct {
		pinned     *identityv1alpha1.Pin
		resolution identity.Resolution
		accepted   bool
		pin        *identityv1alpha1.Pin
	}{
		"a binding without a pin pins the head of the log": {
			resolution: log.resolution(export, 2),
			accepted:   true,
			pin:        pinAt(2),
		},
		// F3
		"a log that extends the pin advances it": {
			pinned:     pinAt(2),
			resolution: log.resolution(export, 3),
			accepted:   true,
			pin:        pinAt(3),
		},
		"the pinned log keeps the pin": {
			pinned:     pinAt(3),
			resolution: log.resolution(export, 3),
			accepted:   true,
			pin:        pinAt(3),
		},
		// S11
		"a shorter log is refused and the pin stays": {
			pinned:     pinAt(3),
			resolution: log.resolution(export, 2),
			pin:        pinAt(3),
		},
		"another log is refused and the pin stays": {
			pinned:     pinAt(3),
			resolution: other.resolution(export, 1),
			pin:        pinAt(3),
		},
		"an identity without a log has no pin": {
			resolution: unlogged,
			accepted:   true,
		},
		"a binding that pinned a log does not go back to an identity without one": {
			pinned:     pinAt(3),
			resolution: unlogged,
			pin:        pinAt(3),
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			pin, accepted := nextIdentityPin(cas.pinned, cas.resolution)
			assert.Equal(t, cas.accepted, accepted)
			assert.Equal(t, cas.pin, pin)
		})
	}
}

func TestPinnedIdentity(t *testing.T) {
	t.Parallel()

	pin := &identityv1alpha1.Pin{
		Sequence: 2,
		Digest:   "digest",
	}
	binding := &apisv1alpha2.APIBinding{Status: apisv1alpha2.APIBindingStatus{
		BoundResources: []apisv1alpha2.BoundAPIResource{
			{Schema: apisv1alpha2.BoundAPIResourceSchema{IdentityHash: "claimed"}},
			{
				Schema:      apisv1alpha2.BoundAPIResourceSchema{IdentityHash: "claimed"},
				IdentityPin: pin,
			},
		},
	}}

	assert.Same(t, pin, pinnedIdentity(binding, "claimed"))
	assert.Nil(t, pinnedIdentity(binding, "another"), "a pin of another identity does not count")
	assert.Nil(t, pinnedIdentity(&apisv1alpha2.APIBinding{}, "claimed"))
}

// S1: an APIExport that claims an identity without being a member is not bound.
func TestReconcileBinding_identityMember(t *testing.T) {
	t.Parallel()

	failure := errors.New("indexer failed")

	cases := map[string]struct {
		identityOf func(*apisv1alpha2.APIExport) (identity.Resolution, bool, error)
		wantReason string
		wantError  bool
	}{
		"an APIExport that is no member of its identity is not bound": {
			identityOf: func(*apisv1alpha2.APIExport) (identity.Resolution, bool, error) {
				return identity.Resolution{}, false, nil
			},
			wantReason: identityv1alpha1.NotMemberReason,
		},
		"an identity that cannot be resolved binds nothing": {
			identityOf: func(*apisv1alpha2.APIExport) (identity.Resolution, bool, error) {
				return identity.Resolution{}, false, failure
			},
			wantReason: apisv1alpha2.InternalErrorReason,
			wantError:  true,
		},
		// S11
		"a log that does not extend the pin of the binding is refused": {
			identityOf: func(export *apisv1alpha2.APIExport) (identity.Resolution, bool, error) {
				return newIdentityLog(t, export).resolution(export, 1), true, nil
			},
			wantReason: identityv1alpha1.PinRefusedReason,
		},
		"an APIExport that is a member is bound": {
			identityOf: func(*apisv1alpha2.APIExport) (identity.Resolution, bool, error) {
				return identity.Resolution{Unlogged: true}, true, nil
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
			if cas.wantReason == identityv1alpha1.PinRefusedReason {
				binding.Status.BoundResources = []apisv1alpha2.BoundAPIResource{{
					Group:    "kcp.io",
					Resource: "widgets",
					Schema:   apisv1alpha2.BoundAPIResourceSchema{IdentityHash: "claimed"},
					IdentityPin: &identityv1alpha1.Pin{
						Sequence: 4,
						Digest:   "the head of the log the binding accepted",
					},
				}}
			}

			c := &controller{
				identityOf: cas.identityOf,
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
			assert.Empty(t, binding.Status.APIExportClusterName, "the binding does not go on to bind the APIExport")
			if cas.wantReason == identityv1alpha1.PinRefusedReason {
				require.Len(t, binding.Status.BoundResources, 1)
				assert.Equal(t, int64(4), binding.Status.BoundResources[0].IdentityPin.Sequence, "a refused binding keeps its pin")
				return
			}
			assert.Empty(t, binding.Status.BoundResources, "nothing is bound under an identity the APIExport does not serve")
		})
	}
}
