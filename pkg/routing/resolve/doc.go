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

// Package resolve turns the cluster segment of a request path into the
// logical cluster the request is for.
//
// A Resolver classifies the segment, looks workspace paths and cluster names
// up in an index and stores what it found in the request context: the logical
// cluster with its shard and workspace type, or the mount a mounted workspace
// points at. Front-proxy and shard share it and differ only in Options.
//
// A segment that is missing, malformed, unknown or not allowed by the options
// is answered with the same 403, so the answer does not tell a caller which
// workspaces exist.
package resolve
