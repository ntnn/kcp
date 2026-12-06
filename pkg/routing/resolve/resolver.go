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
	"errors"
	"fmt"
	"strings"

	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/klog/v2"

	"github.com/kcp-dev/logicalcluster/v3"
	"github.com/kcp-dev/virtual-workspace-framework/pkg/routing/target"

	"github.com/kcp-dev/kcp/pkg/index"
	"github.com/kcp-dev/kcp/pkg/mounts"
)

// systemPrefix starts the names of logical clusters internal to kcp.
const systemPrefix = "system:"

// ErrForbidden is returned for every cluster segment a caller may not reach.
var ErrForbidden = errors.New(target.AccessNotPermittedReason)

// ErrMountInvalid is returned for a mounted workspace whose target cannot be used.
var ErrMountInvalid = errors.New("the mount target of the workspace is invalid")

// UnavailableError is returned for a workspace the index marks unavailable.
type UnavailableError struct {
	// Code is the HTTP status code to answer with.
	Code int
}

func (e *UnavailableError) Error() string {
	return fmt.Sprintf("workspace not available: %d", e.Code)
}

// Index finds the logical cluster or mount behind a workspace path or cluster name.
type Index interface {
	Lookup(path logicalcluster.Path) (index.Result, bool)
}

// Options configures a Resolver.
type Options struct {
	Index Index
	// Shard is the shard the Resolver serves. Clusters on other shards are
	// rejected. Empty accepts clusters on every shard.
	Shard string
	// AllowWildcard accepts requests across all logical clusters.
	AllowWildcard bool
	// AllowSystem accepts the names of logical clusters internal to kcp.
	AllowSystem bool
	// PassUnknownName accepts a cluster name the index does not know, with
	// neither shard nor workspace type. Whoever sets it must reject such
	// requests once the caller is known.
	PassUnknownName bool
	// PassUnavailableName accepts a cluster name although the index marks
	// its workspace unavailable. kcp itself reaches logical clusters by name
	// and has to keep working on one that is not available to its users.
	PassUnavailableName bool
}

func (o *Options) validate() error {
	if o.Index == nil {
		return errors.New("an index is required")
	}
	return nil
}

// Resolver resolves cluster segments.
type Resolver struct {
	opts Options
}

// New returns a Resolver.
func New(opts Options) (*Resolver, error) {
	if err := opts.validate(); err != nil {
		return nil, fmt.Errorf("invalid resolver options: %w", err)
	}
	return &Resolver{opts: opts}, nil
}

// Resolve returns ctx extended with what the cluster segment names.
// That is the request cluster, with shard name and workspace type if the index
// knows it, or the mount and the shard name for a mounted workspace.
// The error is ErrForbidden, ErrMountInvalid or an UnavailableError.
func (resolver *Resolver) Resolve(ctx context.Context, segment string) (context.Context, error) {
	parsed := target.Parse(segment)
	switch parsed.Kind {
	case target.KindWildcard:
		if !resolver.opts.AllowWildcard {
			return nil, ErrForbidden
		}
		return request.WithCluster(ctx, request.Cluster{Wildcard: true}), nil
	case target.KindName, target.KindPath:
		return resolver.lookup(ctx, parsed)
	case target.KindInvalid:
		return nil, ErrForbidden
	default:
		return nil, ErrForbidden
	}
}

func (resolver *Resolver) lookup(ctx context.Context, parsed target.Target) (context.Context, error) {
	logger := klog.FromContext(ctx).WithValues("path", parsed.Path)

	if !resolver.opts.AllowSystem && strings.HasPrefix(parsed.Path.String(), systemPrefix) {
		logger.V(4).Info("system cluster not allowed")
		return nil, ErrForbidden
	}

	result, found := resolver.opts.Index.Lookup(parsed.Path)
	if !found {
		if parsed.Kind == target.KindName && resolver.opts.PassUnknownName {
			return request.WithCluster(ctx, request.Cluster{Name: parsed.Name}), nil
		}
		logger.V(4).Info("unknown cluster")
		return nil, ErrForbidden
	}
	if result.ErrorCode != 0 && (parsed.Kind != target.KindName || !resolver.opts.PassUnavailableName) {
		return nil, &UnavailableError{Code: result.ErrorCode}
	}
	if resolver.opts.Shard != "" && result.Shard != resolver.opts.Shard {
		logger.V(4).Info("cluster is on another shard", "shard", result.Shard)
		return nil, ErrForbidden
	}

	if result.IsMount() {
		return resolver.mount(ctx, parsed.Path, result)
	}

	if result.Cluster.Path() != parsed.Path {
		logger.V(4).Info("rewriting cluster", "to", result.Cluster)
	}
	ctx = request.WithCluster(ctx, request.Cluster{Name: result.Cluster})
	ctx = WithWorkspaceType(ctx, result.Type)
	ctx = WithShardName(ctx, result.Shard)
	return ctx, nil
}

func (resolver *Resolver) mount(ctx context.Context, path logicalcluster.Path, result index.Result) (context.Context, error) {
	logger := klog.FromContext(ctx).WithValues("path", path)

	url, err := mounts.ValidateURL(result.URL)
	if err != nil {
		logger.Error(err, "mount target URL is invalid", "url", result.URL)
		return nil, ErrMountInvalid
	}

	parentPath, _ := path.Split()
	parent, found := resolver.opts.Index.Lookup(parentPath)
	if !found || parent.Cluster.Empty() {
		logger.V(4).Info("parent of mounted workspace not found", "parent", parentPath)
		return nil, ErrForbidden
	}

	ctx = WithMount(ctx, &Mount{
		URL:           url,
		Workspace:     path,
		ParentCluster: parent.Cluster,
	})
	ctx = WithShardName(ctx, result.Shard)
	return ctx, nil
}
