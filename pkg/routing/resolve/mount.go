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

package resolve

import (
	"context"
	"net/url"

	"github.com/kcp-dev/logicalcluster/v3"
)

// Mount is where a request for a mounted workspace has to be forwarded.
type Mount struct {
	// URL is the validated target of the mount.
	URL *url.URL
	// Workspace is the path of the mounted workspace as it was requested.
	Workspace logicalcluster.Path
	// ParentCluster holds the Workspace object describing the mount.
	ParentCluster logicalcluster.Name
}

// WithMount returns a context carrying the mount the request is for.
func WithMount(parent context.Context, mount *Mount) context.Context {
	return context.WithValue(parent, mountKey, mount)
}

// MountFrom returns the mount the request is for, nil if it is for a logical cluster.
func MountFrom(ctx context.Context) *Mount {
	mount, _ := ctx.Value(mountKey).(*Mount)
	return mount
}
