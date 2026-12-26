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

// Package forward forwards requests to a backend.
//
// Headers are scrubbed to an explicit allow-list with some headers
// being explicitly overwritten for e.g. impersonation.
// The forwarder refuses to forward without either impersonation or
// communicating user identity via request headers.
package forward
