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

// Package holder adapts the kinds that hold an identity, APIExport and
// ClusterCachedResource, to the shared handling of identities in package identity,
// and finds the holders of an identity in informer indexers.
//
// It is a package of its own so that controllers and virtual workspaces
// can use it without importing each other.
package holder
