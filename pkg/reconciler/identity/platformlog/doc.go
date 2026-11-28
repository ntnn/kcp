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

// Package platformlog publishes the head of the platform log of identities a shard
// uses on the Shard object of that shard, and compares it with what the other shards
// publish.
//
// Every shard gets its own copy of the platform log file. The copies must be prefixes
// of one another: a shard with a shorter copy has not applied the newer recoveries and
// certifications yet, which is fine, but two copies with different events at one
// position are two different platform logs. No shard can see the file of another, so
// each one publishes the position and the digest of the last event it applies, and
// each one checks what the others publish against its own log. A difference is
// reported on the IdentityPlatformLogConsistent condition of the Shard.
package platformlog
