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

// Package mapping routes requests to the backends named in a mapping file.
//
// A mapping file lists path prefixes and the backend each is forwarded to.
// Load reads and checks it; NewMux turns the mappings into one route table.
// A request that matches no mapping is answered with 403, so the table does
// not tell a caller which paths are mapped.
//
// A mapping whose path declares the cluster, as in
// /services/example/clusters/{cluster}, has that cluster resolved before its
// handler runs. No other mapping gets a cluster, wherever "clusters" appears in
// the path a client sent.
package mapping
