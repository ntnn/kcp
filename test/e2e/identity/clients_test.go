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

package identity

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/rest"

	kcpkubernetesclientset "github.com/kcp-dev/client-go/kubernetes"
	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	kcpclientset "github.com/kcp-dev/sdk/client/clientset/versioned/cluster"
	kcptestinghelpers "github.com/kcp-dev/sdk/testing/helpers"
)

// secretNamespace is where the APIExport controller keeps generated identity secrets.
const secretNamespace = "kcp-system"

// clients are the clients a test talks to a server with.
type clients struct {
	kcp  kcpclientset.ClusterInterface
	kube kcpkubernetesclientset.ClusterInterface
}

func newClients(t *testing.T, cfg *rest.Config) clients {
	t.Helper()

	kcp, err := kcpclientset.NewForConfig(cfg)
	require.NoError(t, err)
	kube, err := kcpkubernetesclientset.NewForConfig(cfg)
	require.NoError(t, err)
	return clients{
		kcp:  kcp,
		kube: kube,
	}
}

// createExport creates an APIExport without resources. An identity needs none.
func (c clients) createExport(t *testing.T, path logicalcluster.Path, name string, exportIdentity *apisv1alpha2.Identity) {
	t.Helper()

	export := &apisv1alpha2.APIExport{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: apisv1alpha2.APIExportSpec{
			Identity: exportIdentity,
		},
	}
	_, err := c.kcp.Cluster(path).ApisV1alpha2().APIExports().Create(t.Context(), export, metav1.CreateOptions{})
	require.NoError(t, err, "creating APIExport %s|%s", path, name)
}

func (c clients) getExport(ctx context.Context, path logicalcluster.Path, name string) (*apisv1alpha2.APIExport, error) {
	return c.kcp.Cluster(path).ApisV1alpha2().APIExports().Get(ctx, name, metav1.GetOptions{})
}

// eventuallyExport waits until the APIExport passes the check and returns it.
func (c clients) eventuallyExport(t *testing.T, path logicalcluster.Path, name string, check func(*apisv1alpha2.APIExport) (bool, string)) *apisv1alpha2.APIExport {
	t.Helper()

	var export *apisv1alpha2.APIExport
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		var err error
		export, err = c.getExport(t.Context(), path, name)
		if err != nil {
			return false, err.Error()
		}
		return check(export)
	}, wait.ForeverTestTimeout, 100*time.Millisecond, "APIExport %s|%s", path, name)
	return export
}

// patchExport applies a JSON merge patch to the APIExport.
func (c clients) patchExport(t *testing.T, path logicalcluster.Path, name, patch string) {
	t.Helper()

	_, err := c.kcp.Cluster(path).ApisV1alpha2().APIExports().Patch(t.Context(), name, types.MergePatchType, []byte(patch), metav1.PatchOptions{})
	require.NoError(t, err, "patching APIExport %s|%s with %s", path, name, patch)
}

// copySecret copies the identity secret of an export into another workspace.
func (c clients) copySecret(t *testing.T, from, to logicalcluster.Path, name string) {
	t.Helper()

	secret, err := c.kube.Cluster(from).CoreV1().Secrets(secretNamespace).Get(t.Context(), name, metav1.GetOptions{})
	require.NoError(t, err)
	_, err = c.kube.Cluster(to).CoreV1().Namespaces().Create(t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: secretNamespace}}, metav1.CreateOptions{})
	require.True(t, err == nil || apierrors.IsAlreadyExists(err), "creating namespace %s|%s: %v", to, secretNamespace, err)
	_, err = c.kube.Cluster(to).CoreV1().Secrets(secretNamespace).Create(t.Context(), &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Data:       secret.Data,
	}, metav1.CreateOptions{})
	require.NoError(t, err)
}

// identityIs returns a check that the IdentityValid condition has the status and, when it is false, the reason.
func identityIs(status corev1.ConditionStatus, reason string) func(*apisv1alpha2.APIExport) (bool, string) {
	return func(export *apisv1alpha2.APIExport) (bool, string) {
		condition := conditions.Get(export, apisv1alpha2.APIExportIdentityValid)
		if condition == nil {
			return false, "no IdentityValid condition"
		}
		if condition.Status != status || (status == corev1.ConditionFalse && condition.Reason != reason) {
			return false, fmt.Sprintf("IdentityValid=%s reason=%q message=%q", condition.Status, condition.Reason, condition.Message)
		}
		return true, ""
	}
}

// identityValid is a check that the export may serve its identity.
func identityValid(export *apisv1alpha2.APIExport) (bool, string) {
	if export.Status.IdentityHash == "" {
		return false, "no identity hash"
	}
	return identityIs(corev1.ConditionTrue, "")(export)
}

// secretRef points at the identity secret the controller generates for an export of that name.
func secretRef(name string) *corev1.SecretReference {
	return &corev1.SecretReference{
		Namespace: secretNamespace,
		Name:      name,
	}
}

// newMasterKeyPatch asks an export for a master key of its own.
var newMasterKeyPatch = fmt.Sprintf(`{"metadata":{"annotations":{%q:"true"}}}`, identityv1alpha1.NewMasterKeyAnnotation)
