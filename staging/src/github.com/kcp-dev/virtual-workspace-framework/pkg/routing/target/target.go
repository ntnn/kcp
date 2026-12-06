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

package target

import (
	"k8s.io/apiserver/pkg/endpoints/request"

	"github.com/kcp-dev/logicalcluster/v3"
)

// Kind is what a cluster segment names.
type Kind int

const (
	// KindInvalid is a missing or malformed segment.
	KindInvalid Kind = iota
	// KindWildcard is every logical cluster.
	KindWildcard
	// KindName is one logical cluster.
	KindName
	// KindPath is a workspace path, to be resolved to a logical cluster.
	KindPath
)

// Target is a classified cluster segment.
type Target struct {
	Kind Kind
	// Name is set for KindName.
	Name logicalcluster.Name
	// Path is set for KindName and KindPath.
	Path logicalcluster.Path
}

// Parse classifies the cluster segment of a request path.
func Parse(segment string) Target {
	path := logicalcluster.NewPath(segment)
	if path == logicalcluster.Wildcard {
		return Target{Kind: KindWildcard}
	}
	if !path.IsValid() {
		return Target{}
	}
	name, ok := path.Name()
	if !ok {
		return Target{
			Kind: KindPath,
			Path: path,
		}
	}
	return Target{
		Kind: KindName,
		Name: name,
		Path: path,
	}
}

// Cluster returns the target as a request cluster.
// It is false for an invalid target and for a workspace path,
// which only an index can turn into a logical cluster.
func (target Target) Cluster() (request.Cluster, bool) {
	switch target.Kind {
	case KindWildcard:
		return request.Cluster{Wildcard: true}, true
	case KindName:
		return request.Cluster{Name: target.Name}, true
	case KindInvalid, KindPath:
		return request.Cluster{}, false
	default:
		return request.Cluster{}, false
	}
}
