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

// Package v1alpha1 holds the types of the key event log of an identity.
// They are shared by every kind that holds an identity, such as APIExport
// and ClusterCachedResource, and are not served as resources of their own.
//
// +k8s:deepcopy-gen=package
// +groupName=identity.kcp.io
// +k8s:openapi-gen=true
// +k8s:openapi-model-package=com.github.kcp-dev.sdk.apis.identity.v1alpha1
package v1alpha1
