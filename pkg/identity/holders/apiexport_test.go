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
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"

	"github.com/kcp-dev/kcp/pkg/identity"
)

func TestAPIExport(t *testing.T) {
	t.Parallel()

	newExport := func() *apisv1alpha2.APIExport {
		return &apisv1alpha2.APIExport{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "export",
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
			Group:    "apis.kcp.io",
			Resource: "apiexports",
			Cluster:  "cluster-a",
			Name:     "export",
		}, APIExport{APIExport: newExport()}.Reference())
	})

	t.Run("an APIExport without spec.identity has no secret reference and an empty identity spec", func(t *testing.T) {
		t.Parallel()

		holder := APIExport{APIExport: newExport()}
		assert.Nil(t, holder.SecretRef())
		assert.Equal(t, identityv1alpha1.HolderSpec{}, holder.IdentitySpec())
		assert.Nil(t, holder.IdentityStatus())
		assert.Empty(t, holder.IdentityHash())
	})

	t.Run("SetSecretRef creates spec.identity", func(t *testing.T) {
		t.Parallel()

		export := newExport()
		APIExport{APIExport: export}.SetSecretRef(secretRef)

		require.NotNil(t, export.Spec.Identity)
		assert.Equal(t, secretRef, export.Spec.Identity.SecretRef)
	})

	t.Run("SetSecretRef keeps the other fields of spec.identity", func(t *testing.T) {
		t.Parallel()

		export := newExport()
		export.Spec.Identity = &apisv1alpha2.Identity{
			HolderSpec: identityv1alpha1.HolderSpec{Hash: "abc"},
		}
		holder := APIExport{APIExport: export}
		holder.SetSecretRef(secretRef)

		assert.Equal(t, secretRef, holder.SecretRef())
		assert.Equal(t, "abc", holder.IdentitySpec().Hash)
	})

	t.Run("hash and status are written to the APIExport", func(t *testing.T) {
		t.Parallel()

		export := newExport()
		holder := APIExport{APIExport: export}
		status := &identityv1alpha1.HolderStatus{Anchor: []byte("anchor")}
		holder.SetIdentityHash("abc")
		holder.SetIdentityStatus(status)

		assert.Equal(t, "abc", export.Status.IdentityHash)
		assert.Same(t, status, export.Status.Identity)
		assert.Equal(t, "abc", holder.IdentityHash())
		assert.Same(t, status, holder.IdentityStatus())
	})
}
