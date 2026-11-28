/*
Copyright 2025 The kcp Authors.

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

package clustercachedresources

import (
	"fmt"

	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/kcp-dev/logicalcluster/v3"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"

	"github.com/kcp-dev/kcp/pkg/identity/holder"
)

const (
	// ByGVRAndLogicalCluster is the name for the index that indexes by an object's gvr and logical cluster.
	ByGVRAndLogicalCluster = "kcp-byGVRAndLogicalCluster"

	// ByIdentityAndGroupResource is the name for the index that indexes by an object's identity hash and group/resource.
	ByIdentityAndGroupResource = "kcp-byIdentityAndGroupResource"

	ByGroupResource = "kcp-byGroupResource"

	// byIdentityInterest is the name for the index of the ClusterCachedResources that
	// must be reconciled when the log of an identity changes.
	byIdentityInterest = "kcp-byIdentityInterest"
)

// indexByIdentityInterest indexes a ClusterCachedResource by the identity it holds and
// the identity it joins. It selects what to reconcile and proves nothing about either.
func indexByIdentityInterest(obj any) ([]string, error) {
	clusterCachedResource, ok := obj.(*cachev1alpha1.ClusterCachedResource)
	if !ok {
		return []string{}, fmt.Errorf("obj %T is not a ClusterCachedResource", obj)
	}
	hashes := holder.Interest(holder.ForClusterCachedResource(clusterCachedResource))
	if hashes == nil {
		return []string{}, nil
	}
	return hashes, nil
}

// IndexByShardAndLogicalClusterAndNamespace is an index function that indexes by an object's gvr and logical cluster.
func IndexByGVRAndLogicalCluster(obj interface{}) ([]string, error) {
	clusterCachedResource := obj.(*cachev1alpha1.ClusterCachedResource)

	if clusterCachedResource.Status.IdentityHash == "" {
		return []string{}, nil
	}
	if clusterCachedResource.Annotations == nil ||
		clusterCachedResource.Annotations[AnnotationResourceKind] == "" ||
		clusterCachedResource.Annotations[AnnotationResourceScope] == "" {
		return []string{}, nil
	}

	return []string{
		GVRAndLogicalClusterKey(
			schema.GroupVersionResource(clusterCachedResource.Spec.GroupVersionResource),
			logicalcluster.From(clusterCachedResource),
		),
	}, nil
}

// IndexByIdentityAndGroupResource is an index function that indexes by an object's identity hash and group/resource.
// Objects with an empty identity hash are not indexed.
func IndexByIdentityAndGroupResource(obj interface{}) ([]string, error) {
	clusterCachedResource := obj.(*cachev1alpha1.ClusterCachedResource)

	if clusterCachedResource.Status.IdentityHash == "" {
		return []string{}, nil
	}
	if clusterCachedResource.Annotations == nil ||
		clusterCachedResource.Annotations[AnnotationResourceKind] == "" ||
		clusterCachedResource.Annotations[AnnotationResourceScope] == "" {
		return []string{}, nil
	}

	gvr := schema.GroupVersionResource(clusterCachedResource.Spec.GroupVersionResource)
	return []string{IdentityAndGroupResourceKey(clusterCachedResource.Status.IdentityHash, gvr.GroupResource())}, nil
}

// IdentityAndGroupResourceKey creates an index key from an identity hash and group/resource.
func IdentityAndGroupResourceKey(identity string, gr schema.GroupResource) string {
	return identity + "|" + gr.String()
}

// IndexByGroupResource is an index function that indexes by an object's group/resource.
func IndexByGroupResource(obj interface{}) ([]string, error) {
	clusterCachedResource := obj.(*cachev1alpha1.ClusterCachedResource)
	if clusterCachedResource.Status.IdentityHash == "" {
		return []string{}, nil
	}
	if clusterCachedResource.Annotations == nil ||
		clusterCachedResource.Annotations[AnnotationResourceKind] == "" ||
		clusterCachedResource.Annotations[AnnotationResourceScope] == "" {
		return []string{}, nil
	}
	gvr := schema.GroupVersionResource(clusterCachedResource.Spec.GroupVersionResource)
	return []string{GroupResourceKey(gvr.GroupResource())}, nil
}

// GroupResourceKey creates an index key from an identity hash and group/resource.
func GroupResourceKey(gr schema.GroupResource) string {
	return gr.String()
}

// GVRAndShardAndLogicalClusterAndNamespaceKey creates an index key from the given parameters.
// Key will be in the form of version.resource.group|cluster.
func GVRAndLogicalClusterKey(gvr schema.GroupVersionResource, cluster logicalcluster.Name) string {
	var key string
	if gvr.Group == "" {
		gvr.Group = "core"
	}
	key += gvr.Version + "." + gvr.Resource + "." + gvr.Group
	if !cluster.Empty() {
		key += "|" + cluster.String()
	}
	return key
}
