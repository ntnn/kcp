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

// Package identity implements the identity of API holders such as APIExports.
//
// An identity is a fixed hash backed by a key event log: a hash-chained list
// of signed establishment events. The inception event starts the log, rotate
// events replace the key that has authority, and recovery events are
// authorised by a seal in the platform log.
//
// Every claim about an identity is checked by signature or digest.
// Nothing is accepted because a status field or a condition says so.
//
// The package is part of the sdk so that everything that reads an identity
// can verify it: the kcp server, its virtual workspaces, the kubectl plugins
// and the controllers of API providers. Besides the log itself it holds the
// machinery every kind of holder shares: the Resolver, which tells the
// verified state of an identity and its members from the holders that claim
// it, and the Reconciler, which keeps the log of one holder.
package identity
