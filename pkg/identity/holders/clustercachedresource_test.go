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

package holders

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kcp-dev/logicalcluster/v3"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"

	"github.com/kcp-dev/kcp/pkg/identity"
)

func TestClusterCachedResource(t *testing.T) {
	t.Parallel()

	newResource := func() *cachev1alpha1.ClusterCachedResource {
		return &cachev1alpha1.ClusterCachedResource{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "resource",
				Annotations: map[string]string{logicalcluster.AnnotationKey: "cluster-a"},
			},
		}
	}
	secretRef := &corev1.SecretReference{
		Namespace: "kcp-system",
		Name:      "export",
	}

	t.Run("Reference names group, resource, logical cluster and name", func(t *testing.T) {
		t.Parallel()

		assert.Equal(t, identity.HolderReference{
			Group:    "cache.kcp.io",
			Resource: "clustercachedresources",
			Cluster:  "cluster-a",
			Name:     "resource",
		}, ClusterCachedResource{ClusterCachedResource: newResource()}.Reference())
	})

	t.Run("a ClusterCachedResource without spec.identity has no secret reference and an empty identity spec", func(t *testing.T) {
		t.Parallel()

		holder := ClusterCachedResource{ClusterCachedResource: newResource()}
		assert.Nil(t, holder.SecretRef())
		assert.Equal(t, identityv1alpha1.HolderSpec{}, holder.IdentitySpec())
		assert.Nil(t, holder.IdentityStatus())
		assert.Empty(t, holder.IdentityHash())
	})

	t.Run("SetSecretRef creates spec.identity", func(t *testing.T) {
		t.Parallel()

		resource := newResource()
		ClusterCachedResource{ClusterCachedResource: resource}.SetSecretRef(secretRef)

		require.NotNil(t, resource.Spec.Identity)
		assert.Equal(t, secretRef, resource.Spec.Identity.SecretRef)
	})

	t.Run("SetSecretRef keeps the other fields of spec.identity", func(t *testing.T) {
		t.Parallel()

		resource := newResource()
		resource.Spec.Identity = &cachev1alpha1.Identity{
			HolderSpec: identityv1alpha1.HolderSpec{Hash: "abc"},
		}
		holder := ClusterCachedResource{ClusterCachedResource: resource}
		holder.SetSecretRef(secretRef)

		assert.Equal(t, secretRef, holder.SecretRef())
		assert.Equal(t, "abc", holder.IdentitySpec().Hash)
	})

	t.Run("hash and status are written to the ClusterCachedResource", func(t *testing.T) {
		t.Parallel()

		resource := newResource()
		holder := ClusterCachedResource{ClusterCachedResource: resource}
		status := &identityv1alpha1.HolderStatus{Anchor: []byte("anchor")}
		holder.SetIdentityHash("abc")
		holder.SetIdentityStatus(status)

		assert.Equal(t, "abc", resource.Status.IdentityHash)
		assert.Same(t, status, resource.Status.Identity)
		assert.Equal(t, "abc", holder.IdentityHash())
		assert.Same(t, status, holder.IdentityStatus())
	})
}
