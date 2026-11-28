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

package holder

import (
	"testing"

	"github.com/stretchr/testify/assert"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"

	"github.com/kcp-dev/kcp/pkg/identity"
)

func TestAPIExport(t *testing.T) {
	t.Parallel()

	export := &apisv1alpha2.APIExport{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "widgets",
			Annotations: map[string]string{logicalcluster.AnnotationKey: "abc123"},
		},
	}
	holder := ForAPIExport(export)

	t.Run("an export without spec.identity has an empty spec and no secret", func(t *testing.T) {
		t.Parallel()
		bare := ForAPIExport(&apisv1alpha2.APIExport{})
		assert.Nil(t, bare.SecretRef())
		assert.Equal(t, identityv1alpha1.HolderSpec{}, bare.Spec())
		assert.Nil(t, bare.Status())
		assert.Empty(t, bare.IdentityHash())
	})

	assert.Equal(t, identity.HolderReference{
		Group:    "apis.kcp.io",
		Resource: "apiexports",
		Cluster:  "abc123",
		Name:     "widgets",
	}, holder.Reference(), "the reference names the logical cluster, not a workspace path")
	assert.Equal(t, "widgets", holder.Meta().GetName())
	assert.Equal(t, apisv1alpha2.APIExportIdentityValid, holder.ValidCondition())

	secretRef := &corev1.SecretReference{
		Namespace: "kcp-system",
		Name:      "widgets",
	}
	spec := identityv1alpha1.HolderSpec{
		Hash:               "11",
		RevokeSharedSecret: true,
	}
	export.Spec.Identity = &apisv1alpha2.Identity{
		SecretRef:  secretRef,
		HolderSpec: spec,
	}
	assert.Equal(t, secretRef, holder.SecretRef())
	assert.Equal(t, spec, holder.Spec())

	holder.SetIdentityHash("22")
	assert.Equal(t, "22", export.Status.IdentityHash, "setters change the export")
	assert.Equal(t, "22", holder.IdentityHash())

	status := &identityv1alpha1.HolderStatus{LogStatus: identityv1alpha1.LogStatusNative}
	holder.SetStatus(status)
	assert.Same(t, status, export.Status.Identity)
	assert.Same(t, status, holder.Status())

	conditions.MarkTrue(holder.Conditions(), holder.ValidCondition())
	assert.True(t, conditions.IsTrue(export, apisv1alpha2.APIExportIdentityValid), "conditions are set on the export")
}
