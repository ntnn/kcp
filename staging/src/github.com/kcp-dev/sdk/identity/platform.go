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

package identity

import (
	"fmt"
)

// Platform is the verified platform log: the seals that authorise
// recovery events and certify legacy identities.
// The zero value is a platform without a log, it seals nothing.
type Platform struct {
	// Hash is the digest of the inception event of the platform log.
	Hash string
	// Sequence is the position of the last event before a fork.
	Sequence int64
	// Head is the digest of the last event before a fork.
	Head string
	// Forked tells that competing events follow Head.
	// Nothing sealed at or after a fork is applied.
	Forked bool

	// digests holds the digest of the event at each position up to Head.
	digests []string
	// sealCount counts the applied seals. The position of a seal
	// is its index in the order of the log plus one.
	sealCount int64
	// sealed holds every identity hash a seal names.
	sealed map[string]bool
	// lastRecovery maps an identity hash to the position of its last recovery seal.
	lastRecovery map[string]int64
	// recoveries maps a recovery seal to the position of its last occurrence.
	recoveries map[Seal]int64
	// certified maps a legacy hash to the inception events certified for it.
	certified map[string][]certification
}

// certification is a certification seal and its position in the platform log.
type certification struct {
	digest string
	seal   int64
}

// VerifyPlatform checks the platform log and returns its seals.
func VerifyPlatform(log Log) (Platform, error) {
	chain, fork, err := verifyChain(log, platformLimits, func(node) (int64, error) {
		return 0, fmt.Errorf("%w: the platform log has no recovery events", ErrInvalidEvent)
	})
	if err != nil {
		return Platform{}, fmt.Errorf("verifying platform log: %w", err)
	}
	if len(chain) == 0 {
		return Platform{}, fmt.Errorf("verifying platform log: %w: the inception event is forked", ErrBadFork)
	}

	head := chain[len(chain)-1]
	platform := Platform{
		Hash:     chain[0].digest,
		Sequence: head.header.sequence,
		Head:     head.digest,
		Forked:   len(fork) > 0,
	}
	for _, link := range chain {
		platform.digests = append(platform.digests, link.digest)
		for _, seal := range link.header.seals {
			platform.apply(seal)
		}
	}
	return platform, nil
}

// MergePlatform returns the one platform log the events of logs agree on,
// as Merge does for the log of an identity. A platform log has no recovery events:
// two events at one position stay a fork.
func MergePlatform(logs ...Log) Log {
	return merge("", platformLimits, nil, logs, func(node) (int64, error) {
		return 0, ErrInvalidEvent
	})
}

// DigestAt returns the digest of the event at a position of the platform log.
func (platform Platform) DigestAt(sequence int64) (string, bool) {
	if sequence < 0 || sequence >= int64(len(platform.digests)) {
		return "", false
	}
	return platform.digests[sequence], true
}

// Contains tells whether the platform log contains the log that ends with the event
// at the position with the digest: that log is a prefix of this one.
// A platform without a log is contained in every platform log.
func (platform Platform) Contains(sequence int64, digest string) bool {
	if digest == "" {
		return true
	}
	own, found := platform.DigestAt(sequence)
	return found && own == digest
}

// apply records seal at the next position.
func (platform *Platform) apply(seal Seal) {
	platform.sealCount++
	if platform.recoveries == nil {
		platform.recoveries = map[Seal]int64{}
		platform.certified = map[string][]certification{}
		platform.sealed = map[string]bool{}
		platform.lastRecovery = map[string]int64{}
	}
	platform.sealed[seal.IdentityHash] = true

	if seal.Type == SealRecovery {
		platform.recoveries[seal] = platform.sealCount
		platform.lastRecovery[seal.IdentityHash] = platform.sealCount
		return
	}

	certified := platform.certified[seal.IdentityHash]
	for index := range certified {
		if certified[index].digest == seal.Digest {
			certified[index].seal = platform.sealCount
			return
		}
	}
	platform.certified[seal.IdentityHash] = append(certified, certification{
		digest: seal.Digest,
		seal:   platform.sealCount,
	})
}

// recovery returns the position of the seal of a recovery event.
// Of several seals of one event the last counts.
func (platform Platform) recovery(hash string, sequence int64, digest string) (int64, bool) {
	position, sealed := platform.recoveries[Seal{
		Type:         SealRecovery,
		IdentityHash: hash,
		Sequence:     sequence,
		Digest:       digest,
	}]
	return position, sealed
}

// certifications returns one entry per inception event certified for hash,
// each with the position of its last seal.
func (platform Platform) certifications(hash string) []certification {
	return platform.certified[hash]
}

// seals tells whether a seal of the platform log names hash.
func (platform Platform) seals(hash string) bool {
	return platform.sealed[hash]
}

// lastCertification returns the position of the last certification seal for hash,
// zero without one.
func (platform Platform) lastCertification(hash string) int64 {
	last := int64(0)
	for _, certification := range platform.certified[hash] {
		last = max(last, certification.seal)
	}
	return last
}
