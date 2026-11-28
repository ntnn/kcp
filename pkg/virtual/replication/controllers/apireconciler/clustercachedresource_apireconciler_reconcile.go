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
	"context"
	"errors"
	"fmt"
	"slices"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/klog/v2"
	"k8s.io/utils/ptr"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	"github.com/kcp-dev/virtual-workspace-framework/pkg/dynamic/apidefinition"
	dynamiccontext "github.com/kcp-dev/virtual-workspace-framework/pkg/dynamic/context"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/identity/holders"
)

func findResourceSchemaByClusterCachedResourceEndpointSlice(
	export *apisv1alpha2.APIExport,
	endpointSlice *cachev1alpha1.ClusterCachedResourceEndpointSlice,
) *apisv1alpha2.ResourceSchema {
	resIdx := slices.IndexFunc(export.Spec.Resources, func(res apisv1alpha2.ResourceSchema) bool {
		return res.Storage.Virtual != nil &&
			ptr.Deref(res.Storage.Virtual.Reference.APIGroup, "") == cachev1alpha1.SchemeGroupVersion.Group &&
			res.Storage.Virtual.Reference.Kind == "ClusterCachedResourceEndpointSlice" &&
			res.Storage.Virtual.Reference.Name == endpointSlice.Name
	})
	if resIdx >= 0 {
		return &export.Spec.Resources[resIdx]
	}
	return nil
}

func (c *APIReconciler) reconcile(ctx context.Context, endpointSlice *cachev1alpha1.ClusterCachedResourceEndpointSlice, apiDomainKey dynamiccontext.APIDomainKey) error {
	logger := klog.FromContext(ctx)

	if endpointSlice == nil {
		c.removeAPIDefinitions(apiDomainKey)
		return nil
	}

	if !conditions.IsTrue(endpointSlice, cachev1alpha1.ClusterCachedResourceValid) ||
		!conditions.IsTrue(endpointSlice, cachev1alpha1.APIExportValid) {
		logger.V(2).Info("ClusterCachedResourceEndpointSlice not ready")
		// A slice that was ready before must not go on serving, e.g. after its ClusterCachedResource lost its identity.
		c.removeAPIDefinitions(apiDomainKey)
		return nil
	}

	// Extract the ClusterCachedResource and APIExport referenced by the endpoint slice.

	clusterCachedResourcePath := logicalcluster.NewPath(endpointSlice.Spec.ClusterCachedResource.Path)
	if clusterCachedResourcePath.Empty() {
		clusterCachedResourcePath = logicalcluster.From(endpointSlice).Path()
	}
	clusterCachedResource, err := c.getClusterCachedResourceByPath(clusterCachedResourcePath, endpointSlice.Spec.ClusterCachedResource.Name)
	if err != nil {
		logger.Error(err, "failed to get ClusterCachedResource for ClusterCachedResourceEndpointSlice")
		return err
	}

	if err := c.checkIdentity(endpointSlice, clusterCachedResource); err != nil {
		logger.Info("ClusterCachedResource is not served", "reason", err.Error())
		c.removeAPIDefinitions(apiDomainKey)
		if errors.Is(err, identity.ErrNotMember) || errors.Is(err, identity.ErrNeedsStatements) || errors.Is(err, identity.ErrPinned) {
			// Reconciled again when a holder of the identity changes.
			return nil
		}
		return err
	}

	exportPath := logicalcluster.NewPath(endpointSlice.Spec.APIExport.Path)
	if exportPath.Empty() {
		exportPath = logicalcluster.From(endpointSlice).Path()
	}
	export, err := c.getAPIExportByPath(exportPath, endpointSlice.Spec.APIExport.Name)
	if err != nil {
		logger.Error(err, "failed to get APIExport for ClusterCachedResourceEndpointSlice")
		return err
	}

	// Next, we should be able to find this slice referenced in the export's resources.

	res := findResourceSchemaByClusterCachedResourceEndpointSlice(export, endpointSlice)
	if res == nil {
		logger.Error(nil, "APIExport doesn't export this ClusterCachedResourceEndpointSlice")
		return nil
	}

	// Get the schema, and check that this actually belongs to the GVR of this ClusterCachedResource.

	sch, err := c.getAPIResourceSchema(logicalcluster.From(export), res.Schema)
	if err != nil {
		logger.Error(err, "failed to get APIResourceSchema for the APIExport")
		return err
	}

	gvr := schema.GroupVersionResource(clusterCachedResource.Spec.GroupVersionResource)

	hasVersionMatch := false
	for i := range sch.Spec.Versions {
		if sch.Spec.Versions[i].Served && sch.Spec.Versions[i].Name == gvr.Version {
			hasVersionMatch = true
			break
		}
	}
	if !hasVersionMatch {
		logger.Error(nil, "referenced APIResourceSchema doesn't serve required version", "gvr", gvr.String())
		return fmt.Errorf("APIResourceSchema %s|%s doesn't serve %s", logicalcluster.From(sch), sch.Name, gvr)
	}

	logger.Info("creating API definition", "gvr", gvr)
	apiDefinition, err := c.createAPIDefinition(sch, clusterCachedResource, export)
	if err != nil {
		// TODO(ncdc): would be nice to expose some sort of user-visible error
		logger.Error(err, "error creating api definition", "gvr", gvr)
		return err
	}

	apiSet := make(apidefinition.APIDefinitionSet)
	for _, version := range sch.Spec.Versions {
		if !version.Served {
			continue
		}
		apiSet[gvr.GroupResource().WithVersion(version.Name)] = apiResourceSchemaApiDefinition{
			APIDefinition: apiDefinition,
			UID:           sch.UID,
			IdentityHash:  clusterCachedResource.Status.IdentityHash,
		}
	}

	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.apiSets[apiDomainKey] = apiSet
	return nil
}

// removeAPIDefinitions stops serving the API domain.
func (c *APIReconciler) removeAPIDefinitions(apiDomainKey dynamiccontext.APIDomainKey) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	delete(c.apiSets, apiDomainKey)
}

// checkIdentityWith returns a function that returns nil when the ClusterCachedResource may be served through the endpoint slice:
// it may serve its identity, and the identity is the one the slice accepted in a state that extends the pin of the slice.
func checkIdentityWith(identityServing *identity.Serving) func(endpointSlice *cachev1alpha1.ClusterCachedResourceEndpointSlice, clusterCachedResource *cachev1alpha1.ClusterCachedResource) error {
	return func(endpointSlice *cachev1alpha1.ClusterCachedResourceEndpointSlice, clusterCachedResource *cachev1alpha1.ClusterCachedResource) error {
		holder := holders.ClusterCachedResource{ClusterCachedResource: clusterCachedResource}
		if err := identityServing.Check(holder); err != nil {
			return err
		}
		if !identityServing.Enabled() {
			return nil
		}
		identityHash := clusterCachedResource.Status.IdentityHash
		if accepted := endpointSlice.Status.IdentityHash; accepted != "" && accepted != identityHash {
			return fmt.Errorf("endpoint slice accepted identity %q, the ClusterCachedResource has identity %q: %w", accepted, identityHash, identity.ErrPinned)
		}
		var pin *identity.Pin
		if endpointSlice.Status.IdentityPin != nil {
			pin = new(identity.PinFromAPI(*endpointSlice.Status.IdentityPin))
		}
		return identityServing.CheckBound(identityHash, holder.Reference(), pin)
	}
}

type apiResourceSchemaApiDefinition struct {
	apidefinition.APIDefinition

	UID          types.UID
	IdentityHash string
}
