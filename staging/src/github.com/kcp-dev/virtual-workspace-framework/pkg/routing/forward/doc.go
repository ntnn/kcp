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

// Package forward builds the reverse proxies kcp components forward requests with.
//
// A forwarder decides two things about every request it passes on: who the
// backend is told the caller is, and whether the caller's own credentials
// travel along. Getting either wrong lets a caller assert an identity it does
// not have, so both are stated once, in Options, and applied in one place.
//
// Identity is how the authenticated user reaches the backend: as request
// header identity headers, by impersonation, or not at all. The caller's
// Authorization and impersonation headers are removed unless PassCredentials
// asks for the backend to evaluate them itself.
//
// Whatever the options, identity headers the client sent are removed before
// any are written, and a transport that does not verify the backend is refused.
package forward
