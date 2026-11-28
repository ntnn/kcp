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

// Package plugin implements the commands for the identities of APIExports and ClusterCachedResources.
package plugin

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"strings"

	"github.com/spf13/cobra"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/cli-runtime/pkg/genericclioptions"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"

	"github.com/kcp-dev/cli/pkg/base"
	pluginhelpers "github.com/kcp-dev/cli/pkg/helpers"
	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/identity"
)

// holderResources are the resources that hold an identity, by the name of the --resource flag.
var holderResources = map[string]schema.GroupVersionResource{
	"apiexports":             apisv1alpha2.SchemeGroupVersion.WithResource("apiexports"),
	"clustercachedresources": cachev1alpha1.SchemeGroupVersion.WithResource("clustercachedresources"),
}

var secretsResource = corev1.SchemeGroupVersion.WithResource("secrets")

// HolderOptions are the options of the commands that work on one holder of an identity.
type HolderOptions struct {
	*base.Options

	// Resource is the resource of the holder, a key of holderResources.
	Resource string
	// Name is the name of the holder in the current workspace.
	Name string

	// clientFor returns a client for a workspace.
	// The empty path is the current workspace.
	clientFor func(workspace logicalcluster.Path) (dynamic.Interface, error)
}

// NewHolderOptions returns the options for a holder with their defaults.
func NewHolderOptions(streams genericclioptions.IOStreams) *HolderOptions {
	return &HolderOptions{
		Options:  base.NewOptions(streams),
		Resource: "apiexports",
	}
}

// BindFlags binds the options to the flags of cmd.
func (o *HolderOptions) BindFlags(cmd *cobra.Command) {
	o.Options.BindFlags(cmd)
	cmd.Flags().StringVar(&o.Resource, "resource", o.Resource,
		"Resource of the object that holds the identity: apiexports or clustercachedresources.")
}

// Complete takes the name of the holder from args and prepares the clients.
func (o *HolderOptions) Complete(args []string) error {
	if err := o.Options.Complete(); err != nil {
		return err
	}
	if len(args) > 0 {
		o.Name = args[0]
	}
	if o.clientFor == nil {
		o.clientFor = o.dynamicClientFor
	}
	return nil
}

// Validate checks the options.
func (o *HolderOptions) Validate() error {
	if o.Name == "" {
		return fmt.Errorf("the name of the object that holds the identity is required as an argument")
	}
	if _, known := holderResources[o.Resource]; !known {
		return fmt.Errorf("unknown resource %q: an identity is held by apiexports or clustercachedresources", o.Resource)
	}
	return o.Options.Validate()
}

// dynamicClientFor returns a client for the workspace, the current one for the empty path.
func (o *HolderOptions) dynamicClientFor(workspace logicalcluster.Path) (dynamic.Interface, error) {
	cfg, err := o.ClientConfig.ClientConfig()
	if err != nil {
		return nil, err
	}
	if !workspace.Empty() {
		u, _, err := pluginhelpers.ParseClusterURL(cfg.Host)
		if err != nil {
			return nil, fmt.Errorf("current URL %q does not point to a workspace: %w", cfg.Host, err)
		}
		u.Path = path.Join(u.Path, workspace.RequestPath())
		cfg = rest.CopyConfig(cfg)
		cfg.Host = u.String()
	}
	return dynamic.NewForConfig(cfg)
}

// holder is an object that holds an identity, as far as the commands need it.
type holder struct {
	resource schema.GroupVersionResource
	object   *unstructured.Unstructured

	reference  identity.HolderReference
	hash       string
	spec       identityv1alpha1.HolderSpec
	secretRef  *corev1.SecretReference
	status     identityv1alpha1.HolderStatus
	conditions []condition
}

// condition is a condition of a holder that tells of its identity.
type condition struct {
	Type    string `json:"type"`
	Status  string `json:"status"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

// identitySpec is spec.identity of every kind that holds an identity.
type identitySpec struct {
	SecretRef                   *corev1.SecretReference `json:"secretRef,omitempty"`
	identityv1alpha1.HolderSpec `json:",inline"`
}

// decodeField decodes the field at the path of the object into out.
// It reports whether the field is set.
func decodeField(object *unstructured.Unstructured, out any, fields ...string) (bool, error) {
	value, found, err := unstructured.NestedFieldNoCopy(object.Object, fields...)
	if err != nil || !found {
		return false, err
	}
	// The API types decode from JSON, as the API server stores them.
	data, err := json.Marshal(value)
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return false, fmt.Errorf("decoding %s: %w", strings.Join(fields, "."), err)
	}
	return true, nil
}

// getHolder reads the holder with the name in the workspace, the current one for the empty path.
func (o *HolderOptions) getHolder(ctx context.Context, workspace logicalcluster.Path, name string) (*holder, error) {
	client, err := o.clientFor(workspace)
	if err != nil {
		return nil, err
	}
	resource := holderResources[o.Resource]
	object, err := client.Resource(resource).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("getting %s %q: %w", resource.Resource, name, err)
	}

	found := &holder{
		resource: resource,
		object:   object,
		reference: identity.HolderReference{
			Group:    resource.Group,
			Resource: resource.Resource,
			Cluster:  logicalcluster.From(object).String(),
			Name:     object.GetName(),
		},
	}
	if found.reference.Cluster == "" {
		return nil, fmt.Errorf("%s %q does not tell its logical cluster", resource.Resource, name)
	}
	found.hash, _, err = unstructured.NestedString(object.Object, "status", "identityHash")
	if err != nil {
		return nil, err
	}
	var spec identitySpec
	if _, err := decodeField(object, &spec, "spec", "identity"); err != nil {
		return nil, err
	}
	found.spec, found.secretRef = spec.HolderSpec, spec.SecretRef
	if _, err := decodeField(object, &found.status, "status", "identity"); err != nil {
		return nil, err
	}
	var conditions []condition
	if _, err := decodeField(object, &conditions, "status", "conditions"); err != nil {
		return nil, err
	}
	for _, condition := range conditions {
		if strings.Contains(condition.Type, "Identity") {
			found.conditions = append(found.conditions, condition)
		}
	}
	return found, nil
}

// patchIdentitySpec merges fields into spec.identity of the holder in the current workspace.
func (o *HolderOptions) patchIdentitySpec(ctx context.Context, target *holder, fields map[string]any) error {
	return o.patch(ctx, target, map[string]any{"spec": map[string]any{"identity": fields}})
}

// annotate sets an annotation of the holder in the current workspace.
func (o *HolderOptions) annotate(ctx context.Context, target *holder, annotation, value string) error {
	return o.patch(ctx, target, map[string]any{"metadata": map[string]any{"annotations": map[string]any{annotation: value}}})
}

// patch merges fields into the holder in the current workspace.
func (o *HolderOptions) patch(ctx context.Context, target *holder, fields map[string]any) error {
	client, err := o.clientFor(logicalcluster.Path{})
	if err != nil {
		return err
	}
	patch, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	_, err = client.Resource(target.resource).Patch(ctx, target.object.GetName(), types.MergePatchType, patch, metav1.PatchOptions{})
	if err != nil {
		return fmt.Errorf("updating %s %q: %w", target.resource.Resource, target.object.GetName(), err)
	}
	return nil
}

// getSecret reads the secret of the holder in the current workspace.
func (o *HolderOptions) getSecret(ctx context.Context, target *holder) (*corev1.Secret, error) {
	if target.secretRef == nil {
		return nil, fmt.Errorf("%s %q references no secret", target.resource.Resource, target.object.GetName())
	}
	client, err := o.clientFor(logicalcluster.Path{})
	if err != nil {
		return nil, err
	}
	object, err := client.Resource(secretsResource).Namespace(target.secretRef.Namespace).Get(ctx, target.secretRef.Name, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("getting secret %s/%s: %w", target.secretRef.Namespace, target.secretRef.Name, err)
	}
	secret := &corev1.Secret{}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(object.Object, secret); err != nil {
		return nil, err
	}
	return secret, nil
}
