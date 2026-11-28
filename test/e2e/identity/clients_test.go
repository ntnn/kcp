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
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/rest"

	kcpdynamic "github.com/kcp-dev/client-go/dynamic"
	kcpkubernetesclientset "github.com/kcp-dev/client-go/kubernetes"
	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	kcpclientset "github.com/kcp-dev/sdk/client/clientset/versioned/cluster"
	kcptesting "github.com/kcp-dev/sdk/testing"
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

// createSheriffsExport creates a schema for sheriffs in the group and an APIExport, named like the group, that exports it.
func (c clients) createSheriffsExport(t *testing.T, path logicalcluster.Path, group string, exportIdentity *apisv1alpha2.Identity) {
	t.Helper()

	schemaJSON, err := json.Marshal(&apiextensionsv1.JSONSchemaProps{Type: "object"})
	require.NoError(t, err)
	sheriffsSchema := &apisv1alpha1.APIResourceSchema{
		ObjectMeta: metav1.ObjectMeta{Name: "today.sheriffs." + group},
		Spec: apisv1alpha1.APIResourceSchemaSpec{
			Group: group,
			Names: apiextensionsv1.CustomResourceDefinitionNames{
				Plural:   "sheriffs",
				Singular: "sheriff",
				Kind:     "Sheriff",
				ListKind: "SheriffList",
			},
			Scope: apiextensionsv1.NamespaceScoped,
			Versions: []apisv1alpha1.APIResourceVersion{{
				Name:    "v1",
				Served:  true,
				Storage: true,
				Schema:  runtime.RawExtension{Raw: schemaJSON},
			}},
		},
	}
	_, err = c.kcp.Cluster(path).ApisV1alpha1().APIResourceSchemas().Create(t.Context(), sheriffsSchema, metav1.CreateOptions{})
	require.NoError(t, err, "creating APIResourceSchema %s|%s", path, sheriffsSchema.Name)

	export := &apisv1alpha2.APIExport{
		ObjectMeta: metav1.ObjectMeta{Name: group},
		Spec: apisv1alpha2.APIExportSpec{
			Identity: exportIdentity,
			Resources: []apisv1alpha2.ResourceSchema{{
				Name:   "sheriffs",
				Group:  group,
				Schema: sheriffsSchema.Name,
				Storage: apisv1alpha2.ResourceSchemaStorage{
					CRD: &apisv1alpha2.ResourceSchemaStorageCRD{},
				},
			}},
		},
	}
	_, err = c.kcp.Cluster(path).ApisV1alpha2().APIExports().Create(t.Context(), export, metav1.CreateOptions{})
	require.NoError(t, err, "creating APIExport %s|%s", path, export.Name)
}

// bind creates an APIBinding, named like the export, in the consumer workspace. It does not wait for it.
func (c clients) bind(t *testing.T, exportPath logicalcluster.Path, exportName string, consumerPath logicalcluster.Path) {
	t.Helper()

	binding := &apisv1alpha2.APIBinding{
		ObjectMeta: metav1.ObjectMeta{Name: exportName},
		Spec: apisv1alpha2.APIBindingSpec{
			Reference: apisv1alpha2.BindingReference{
				Export: &apisv1alpha2.ExportBindingReference{
					Path: exportPath.String(),
					Name: exportName,
				},
			},
		},
	}
	// The binding API is served asynchronously in a new workspace.
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		_, err := c.kcp.Cluster(consumerPath).ApisV1alpha2().APIBindings().Create(t.Context(), binding, metav1.CreateOptions{})
		if err != nil && !apierrors.IsAlreadyExists(err) {
			return false, err.Error()
		}
		return true, ""
	}, wait.ForeverTestTimeout, 100*time.Millisecond, "creating APIBinding %s|%s", consumerPath, exportName)
}

// eventuallyBinding waits until the APIBinding passes the check and returns it.
func (c clients) eventuallyBinding(t *testing.T, path logicalcluster.Path, name string, check func(*apisv1alpha2.APIBinding) (bool, string)) *apisv1alpha2.APIBinding {
	t.Helper()

	var binding *apisv1alpha2.APIBinding
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		var err error
		binding, err = c.kcp.Cluster(path).ApisV1alpha2().APIBindings().Get(t.Context(), name, metav1.GetOptions{})
		if err != nil {
			return false, err.Error()
		}
		return check(binding)
	}, wait.ForeverTestTimeout, 100*time.Millisecond, "APIBinding %s|%s", path, name)
	return binding
}

// bound is a check that the APIBinding bound its resources.
func bound(binding *apisv1alpha2.APIBinding) (bool, string) {
	if !conditions.IsTrue(binding, apisv1alpha2.InitialBindingCompleted) || len(binding.Status.BoundResources) == 0 {
		return false, fmt.Sprintf("conditions: %v", binding.Status.Conditions)
	}
	return true, ""
}

// notServed is a check that the APIBinding refuses its APIExport because it may not serve its identity.
func notServed(binding *apisv1alpha2.APIBinding) (bool, string) {
	condition := conditions.Get(binding, apisv1alpha2.APIExportValid)
	if condition == nil || condition.Status != corev1.ConditionFalse || condition.Reason != identityv1alpha1.IdentityNotServedReason {
		return false, fmt.Sprintf("APIExportValid: %v", condition)
	}
	return true, ""
}

// sheriffsResource returns the resource of the sheriffs of a group.
func sheriffsResource(group string) schema.GroupVersionResource {
	return schema.GroupVersionResource{
		Group:    group,
		Version:  "v1",
		Resource: "sheriffs",
	}
}

// createSheriff creates an instance in the workspace. A new binding is served asynchronously.
func createSheriff(t *testing.T, cfg *rest.Config, path logicalcluster.Path, group, name string) {
	t.Helper()

	dynamicClient, err := kcpdynamic.NewForConfig(cfg)
	require.NoError(t, err)
	sheriff := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": group + "/v1",
			"kind":       "Sheriff",
			"metadata": map[string]any{
				"name": name,
			},
		},
	}
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		_, err := dynamicClient.Cluster(path).Resource(sheriffsResource(group)).Namespace("default").Create(t.Context(), sheriff, metav1.CreateOptions{})
		if err != nil {
			return false, err.Error()
		}
		return true, ""
	}, wait.ForeverTestTimeout, 100*time.Millisecond, "creating sheriff %s|%s", path, name)
}

// getSheriff reads an instance in the workspace.
func getSheriff(ctx context.Context, cfg *rest.Config, path logicalcluster.Path, group, name string) error {
	dynamicClient, err := kcpdynamic.NewForConfig(cfg)
	if err != nil {
		return err
	}
	_, err = dynamicClient.Cluster(path).Resource(sheriffsResource(group)).Namespace("default").Get(ctx, name, metav1.GetOptions{})
	return err
}

// requireSheriff requires that the instance is served in the workspace. Serving starts asynchronously after a restart.
func requireSheriff(t *testing.T, cfg *rest.Config, path logicalcluster.Path, group, name string) {
	t.Helper()

	kcptestinghelpers.Eventually(t, func() (bool, string) {
		if err := getSheriff(t.Context(), cfg, path, group, name); err != nil {
			return false, err.Error()
		}
		return true, ""
	}, wait.ForeverTestTimeout, 100*time.Millisecond, "sheriff %s|%s is not served", path, name)
}

// virtualWorkspaceSheriffs lists the sheriffs of every workspace through the virtual workspace of an APIExport,
// on every shard. It returns their names, or the error of the first shard that refused.
func virtualWorkspaceSheriffs(ctx context.Context, cfg *rest.Config, exportCluster, exportName, group string) ([]string, error) {
	shards, err := kcptesting.ListShards(ctx, cfg)
	if err != nil {
		return nil, err
	}

	var names []string
	for _, shard := range shards.Items {
		if shard.Spec.VirtualWorkspaceURL == "" {
			continue
		}
		vwConfig := rest.CopyConfig(cfg)
		vwConfig.Host = shard.Spec.VirtualWorkspaceURL + "/services/apiexport/" + exportCluster + "/" + exportName
		dynamicClient, err := kcpdynamic.NewForConfig(vwConfig)
		if err != nil {
			return nil, err
		}
		list, err := dynamicClient.Cluster(logicalcluster.Wildcard).Resource(sheriffsResource(group)).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, fmt.Errorf("shard %s: %w", shard.Name, err)
		}
		for _, sheriff := range list.Items {
			names = append(names, sheriff.GetName())
		}
	}
	return names, nil
}

// joinNames renders names for the reason of a failed wait.
func joinNames(names []string) string {
	return strings.Join(names, ", ")
}

// containsAll reports whether every wanted name is among the names.
func containsAll(names []string, wanted ...string) bool {
	for _, name := range wanted {
		if !slices.Contains(names, name) {
			return false
		}
	}
	return true
}
