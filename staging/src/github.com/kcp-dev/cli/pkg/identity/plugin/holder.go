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

package plugin

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/kcp-dev/logicalcluster/v3"
	"github.com/kcp-dev/sdk/apis/apis"
	"github.com/kcp-dev/sdk/apis/cache"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	kcpclientset "github.com/kcp-dev/sdk/client/clientset/versioned/cluster"
	"github.com/kcp-dev/sdk/identity"
)

// holderKind is a kind of object that holds an API identity.
type holderKind struct {
	group, resource string
	// names are what the kind is called on the command line.
	names []string

	get   func(ctx context.Context, client kcpclientset.ClusterInterface, path logicalcluster.Path, name string) (*holder, error)
	patch func(ctx context.Context, client kcpclientset.ClusterInterface, path logicalcluster.Path, name string, patch []byte) error
}

// holder is the identity view of an APIExport or a ClusterCachedResource.
type holder struct {
	kind    *holderKind
	cluster logicalcluster.Name
	name    string

	identityHash string
	secretRef    *corev1.SecretReference
	spec         identityv1alpha1.HolderSpec
	// status is nil when the holder publishes nothing about its identity.
	status     *identityv1alpha1.HolderStatus
	conditions conditionsv1alpha1.Conditions
}

// reference returns the location of the holder.
func (h *holder) reference() identity.HolderReference {
	return identity.HolderReference{
		Group:    h.kind.group,
		Resource: h.kind.resource,
		Cluster:  h.cluster.String(),
		Name:     h.name,
	}
}

var apiExportKind = &holderKind{
	group:    apis.GroupName,
	resource: "apiexports",
	names:    []string{"apiexport", "apiexports", "apiexport.apis.kcp.io", "apiexports.apis.kcp.io"},
	get: func(ctx context.Context, client kcpclientset.ClusterInterface, path logicalcluster.Path, name string) (*holder, error) {
		export, err := client.Cluster(path).ApisV1alpha2().APIExports().Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		h := &holder{
			cluster:      logicalcluster.From(export),
			name:         export.Name,
			identityHash: export.Status.IdentityHash,
			status:       export.Status.Identity,
			conditions:   export.Status.Conditions,
		}
		if export.Spec.Identity != nil {
			h.secretRef = export.Spec.Identity.SecretRef
			h.spec = export.Spec.Identity.HolderSpec
		}
		return h, nil
	},
	patch: func(ctx context.Context, client kcpclientset.ClusterInterface, path logicalcluster.Path, name string, patch []byte) error {
		_, err := client.Cluster(path).ApisV1alpha2().APIExports().Patch(ctx, name, types.MergePatchType, patch, metav1.PatchOptions{})
		return err
	},
}

var clusterCachedResourceKind = &holderKind{
	group:    cache.GroupName,
	resource: "clustercachedresources",
	names:    []string{"clustercachedresource", "clustercachedresources", "clustercachedresource.cache.kcp.io", "clustercachedresources.cache.kcp.io"},
	get: func(ctx context.Context, client kcpclientset.ClusterInterface, path logicalcluster.Path, name string) (*holder, error) {
		resource, err := client.Cluster(path).CacheV1alpha1().ClusterCachedResources().Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		h := &holder{
			cluster:      logicalcluster.From(resource),
			name:         resource.Name,
			identityHash: resource.Status.IdentityHash,
			status:       resource.Status.Identity,
			conditions:   resource.Status.Conditions,
		}
		if resource.Spec.Identity != nil {
			h.secretRef = resource.Spec.Identity.SecretRef
			h.spec = resource.Spec.Identity.HolderSpec
		}
		return h, nil
	},
	patch: func(ctx context.Context, client kcpclientset.ClusterInterface, path logicalcluster.Path, name string, patch []byte) error {
		_, err := client.Cluster(path).CacheV1alpha1().ClusterCachedResources().Patch(ctx, name, types.MergePatchType, patch, metav1.PatchOptions{})
		return err
	},
}

var holderKinds = []*holderKind{apiExportKind, clusterCachedResourceKind}

// holderKindFor returns the kind of holder that is called by the name on the command line.
func holderKindFor(name string) (*holderKind, error) {
	for _, kind := range holderKinds {
		for _, known := range kind.names {
			if strings.EqualFold(name, known) {
				return kind, nil
			}
		}
	}
	return nil, fmt.Errorf("%q does not hold an API identity, expected apiexport or clustercachedresource", name)
}

// getHolder reads the holder with the name in the workspace.
func getHolder(ctx context.Context, client kcpclientset.ClusterInterface, kind *holderKind, path logicalcluster.Path, name string) (*holder, error) {
	h, err := kind.get(ctx, client, path, name)
	if err != nil {
		return nil, fmt.Errorf("reading %s %s|%s: %w", kind.resource, path, name, err)
	}
	h.kind = kind
	if h.cluster.Empty() {
		return nil, fmt.Errorf("%s %s|%s does not say which logical cluster it is in", kind.resource, path, name)
	}
	return h, nil
}

// identityPatch returns a JSON merge patch that sets the fields of spec.identity.
// A field given as a signed object replaces the one the holder has:
// a merge patch keeps every field it does not mention, so the optional fields
// the object does not have are set to null. Without that the signature would not verify.
func identityPatch(fields map[string]any) ([]byte, error) {
	replaced := make(map[string]any, len(fields))
	for name, value := range fields {
		if value == nil {
			replaced[name] = nil
			continue
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			return nil, fmt.Errorf("encoding spec.identity.%s: %w", name, err)
		}
		object := map[string]any{}
		if err := json.Unmarshal(encoded, &object); err != nil {
			return nil, fmt.Errorf("encoding spec.identity.%s: %w", name, err)
		}
		for _, optional := range optionalFields[name] {
			if _, set := object[optional]; !set {
				object[optional] = nil
			}
		}
		replaced[name] = object
	}
	return json.Marshal(map[string]any{
		"spec": map[string]any{
			"identity": replaced,
		},
	})
}

// optionalFields are the fields of the signed objects in spec.identity that are left out when empty.
var optionalFields = map[string][]string{
	"statement": {"members", "nextMasterKey", "nextMasterProof"},
	"recovery":  {"members"},
}
