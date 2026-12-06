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

	"github.com/kcp-dev/logicalcluster/v3"
)

type contextKey int

const (
	shardNameKey contextKey = iota
	shardNameHolderKey
	workspaceTypeKey
	mountKey
)

// WithShardName returns a context carrying the name of the shard hosting the
// request's logical cluster. It also fills a ShardNameHolder found in parent.
func WithShardName(parent context.Context, shardName string) context.Context {
	if holder := ShardNameHolderFrom(parent); holder != nil {
		holder.Name = shardName
	}
	return context.WithValue(parent, shardNameKey, shardName)
}

// ShardNameFrom returns the name of the shard hosting the request's logical
// cluster, empty if it is not known.
func ShardNameFrom(ctx context.Context) string {
	shardName, _ := ctx.Value(shardNameKey).(string)
	return shardName
}

// ShardNameHolder receives the shard name once it is resolved. A handler in
// front of the Resolver puts one into the context to learn the shard name
// although it only keeps the context it passed down.
type ShardNameHolder struct {
	Name string
}

// WithShardNameHolder returns a context carrying a ShardNameHolder, and the
// holder. A holder already in parent is reused.
func WithShardNameHolder(parent context.Context) (context.Context, *ShardNameHolder) {
	if holder := ShardNameHolderFrom(parent); holder != nil {
		return parent, holder
	}
	holder := &ShardNameHolder{}
	return context.WithValue(parent, shardNameHolderKey, holder), holder
}

// ShardNameHolderFrom returns the ShardNameHolder of the context, nil if it has none.
func ShardNameHolderFrom(ctx context.Context) *ShardNameHolder {
	holder, _ := ctx.Value(shardNameHolderKey).(*ShardNameHolder)
	return holder
}

// WithWorkspaceType returns a context carrying the type of the request's workspace.
func WithWorkspaceType(parent context.Context, workspaceType logicalcluster.Path) context.Context {
	return context.WithValue(parent, workspaceTypeKey, workspaceType)
}

// WorkspaceTypeFrom returns the type of the request's workspace,
// logicalcluster.None if it is not known.
func WorkspaceTypeFrom(ctx context.Context) logicalcluster.Path {
	workspaceType, ok := ctx.Value(workspaceTypeKey).(logicalcluster.Path)
	if !ok {
		return logicalcluster.None
	}
	return workspaceType
}
