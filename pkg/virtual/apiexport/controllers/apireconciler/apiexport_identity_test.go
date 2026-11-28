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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	"github.com/kcp-dev/virtual-workspace-framework/pkg/dynamic/apidefinition"
	dynamiccontext "github.com/kcp-dev/virtual-workspace-framework/pkg/dynamic/context"

	"github.com/kcp-dev/kcp/pkg/identity"
)

// F5: the virtual workspace of an APIExport that may not serve its identity serves nothing.
func TestAPIReconciler_reconcile_identity(t *testing.T) {
	t.Parallel()

	const key = dynamiccontext.APIDomainKey("provider/export")
	export := &apisv1alpha2.APIExport{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "export",
			Annotations: map[string]string{logicalcluster.AnnotationKey: "provider"},
		},
		Status: apisv1alpha2.APIExportStatus{IdentityHash: "hash"},
	}

	cases := map[string]struct {
		identityErr error
		wantErr     bool
		wantServed  bool
	}{
		"export that is no member of its identity":         {identity.ErrNotMember, false, false},
		"export that needs statements on a shard without":  {identity.ErrNeedsStatements, false, false},
		"export whose identity cannot be resolved for now": {identity.ErrNotSynced, true, true},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			c := &APIReconciler{
				apiSets: map[dynamiccontext.APIDomainKey]apidefinition.APIDefinitionSet{
					key: {},
				},
				checkIdentity: func(checked *apisv1alpha2.APIExport) error {
					assert.Same(t, export, checked)
					return cas.identityErr
				},
			}

			err := c.reconcile(t.Context(), export, key)
			if cas.wantErr {
				require.ErrorIs(t, err, cas.identityErr, "the reconciliation is tried again")
			} else {
				require.NoError(t, err)
			}
			_, served := c.apiSets[key]
			assert.Equal(t, cas.wantServed, served)
		})
	}
}
