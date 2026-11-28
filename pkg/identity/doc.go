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

// Package identity implements API identities whose hash stays fixed
// while the master key behind it is replaced.
//
// An identity is anchored in its first master public key.
// The master key signs statements naming the holders that may serve the identity,
// possession proofs for holders that have the key,
// and transitions to a next master key.
// A platform key certifies the anchor of an identity that predates this model
// and signs recoveries.
//
// Nothing here trusts a status field or a condition:
// every claim is accepted because a signature verifies.
package identity
