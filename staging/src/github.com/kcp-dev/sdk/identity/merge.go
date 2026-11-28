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
	"bytes"
	"cmp"
	"slices"
)

// Merge returns the one log the events of logs agree on.
// The result depends on the set of events only, not on their order or on duplicates.
//
//  1. Of the recovery events sealed in the platform log the one sealed last wins.
//     It confirms the chain below it and supersedes every other event
//     at its position or later that does not descend from it.
//  2. Two valid events at one position are a fork. The log ends before it,
//     the two events with the lowest digests are kept as evidence.
//  3. Otherwise the longest valid chain.
//
// Events that do not verify are dropped. The result is empty when no chain
// starts at an inception event of the identity.
func Merge(hash string, platform Platform, logs ...Log) Log {
	return merge(hash, identityLimits, platform.certifications(hash), logs, func(recovery node) (int64, error) {
		seal, sealed := platform.recovery(hash, recovery.header.sequence, recovery.digest)
		if !sealed {
			return 0, ErrNotSealed
		}
		return seal, nil
	})
}

// tree holds the events of several logs by the event they follow.
type tree struct {
	limits limits
	// inceptions is sorted by digest.
	inceptions []node
	byDigest   map[string]node
	// children holds the events that name a digest as previous event, sorted by digest.
	// Whether a child is valid depends on its parent, see validChildren.
	children map[string][]node
}

func merge(hash string, lim limits, certified []certification, logs []Log, sealOf func(recovery node) (int64, error)) Log {
	events := newTree(lim, logs, sealOf)

	roots := events.legacyRoots(certified)
	if native, found := events.byDigest[hash]; found && native.event.Inception != nil {
		roots = []node{native}
	}

	var chain []node
	winner, recovered := events.lastRecovery(roots)
	switch {
	case recovered:
		chain = events.pathTo(winner)
	case len(roots) == 0:
		return Log{}
	case len(roots) == 1 || len(certified) > 1:
		// Several certified inception events: Verify refuses any of them,
		// the lowest digest keeps the result independent of the order.
		chain = roots[:1]
	default:
		return Log{Fork: eventsOf(roots[:2])}
	}

	for {
		children := events.validChildren(chain[len(chain)-1])
		if len(children) == 0 {
			return Log{Events: eventsOf(chain)}
		}
		if len(children) > 1 {
			return Log{
				Events: eventsOf(chain),
				Fork:   eventsOf(children[:2]),
			}
		}
		chain = append(chain, children[0])
	}
}

// newTree indexes every event of logs that verifies on its own:
// well formed, within the limits, signed by its own key or sealed.
func newTree(lim limits, logs []Log, sealOf func(recovery node) (int64, error)) tree {
	events := tree{
		limits:   lim,
		byDigest: map[string]node{},
		children: map[string][]node{},
	}

	for _, log := range logs {
		for _, event := range slices.Concat(log.Events, log.Fork) {
			link, err := verifyAlone(event, lim, sealOf)
			if err != nil {
				continue
			}
			// One body may arrive with several valid signatures. Keeping the lowest
			// makes the result independent of the order.
			known, found := events.byDigest[link.digest]
			if found && bytes.Compare(known.event.Signature, link.event.Signature) <= 0 {
				continue
			}
			events.byDigest[link.digest] = link
		}
	}

	for _, link := range events.byDigest {
		if link.event.Inception != nil {
			events.inceptions = append(events.inceptions, link)
			continue
		}
		events.children[link.header.previous] = append(events.children[link.header.previous], link)
	}
	byDigest := func(a, b node) int {
		return cmp.Compare(a.digest, b.digest)
	}
	slices.SortFunc(events.inceptions, byDigest)
	for _, children := range events.children {
		slices.SortFunc(children, byDigest)
	}
	return events
}

// verifyAlone checks what can be checked of an event without its predecessor.
func verifyAlone(event Event, lim limits, sealOf func(recovery node) (int64, error)) (node, error) {
	head, err := event.header()
	if err != nil {
		return node{}, err
	}
	if err := checkHeader(head, lim); err != nil {
		return node{}, err
	}
	digest, err := Digest(event)
	if err != nil {
		return node{}, err
	}
	link := node{
		event:  event,
		digest: digest,
		header: head,
	}

	if event.Recovery != nil {
		if len(event.Signature) != 0 {
			return node{}, ErrInvalidEvent
		}
		link.seal, err = sealOf(link)
		if err != nil {
			return node{}, err
		}
		return link, nil
	}

	if err := event.verifySignature(head.publicKey); err != nil {
		return node{}, err
	}
	return link, nil
}

// validChildren returns the events that verify as successor of parent, sorted by digest.
func (events tree) validChildren(parent node) []node {
	var valid []node
	for _, child := range events.children[parent.digest] {
		if child.header.sequence != parent.header.sequence+1 {
			continue
		}
		if child.header.sequence >= int64(events.limits.events) {
			continue
		}
		committed := slices.Contains(parent.header.nextKeyDigests, KeyDigest(child.header.publicKey))
		if child.event.Recovery == nil && !committed {
			continue
		}
		valid = append(valid, child)
	}
	return valid
}

// legacyRoots returns the inception events a legacy identity may start at.
func (events tree) legacyRoots(certified []certification) []node {
	lastCertification := int64(0)
	for _, certification := range certified {
		lastCertification = max(lastCertification, certification.seal)
	}
	// A recovery sealed after every certification confirms its own inception event.
	winner, recovered := events.lastRecovery(events.inceptions)
	if len(certified) == 0 || (recovered && winner.seal > lastCertification) {
		return events.inceptions
	}

	var roots []node
	for _, inception := range events.inceptions {
		isCertified := slices.ContainsFunc(certified, func(certification certification) bool {
			return certification.digest == inception.digest
		})
		if isCertified {
			roots = append(roots, inception)
		}
	}
	return roots
}

// lastRecovery returns the recovery event sealed last in the platform log
// of those a valid chain connects to one of roots.
func (events tree) lastRecovery(roots []node) (node, bool) {
	var winner node
	found := false
	pending := slices.Clone(roots)
	for len(pending) > 0 {
		link := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if link.event.Recovery != nil && link.seal > winner.seal {
			winner = link
			found = true
		}
		pending = append(pending, events.validChildren(link)...)
	}
	return winner, found
}

// pathTo returns the chain from the inception event to link.
// link must be reached through valid children.
func (events tree) pathTo(link node) []node {
	path := []node{link}
	for link.event.Inception == nil {
		link = events.byDigest[link.header.previous]
		path = append(path, link)
	}
	slices.Reverse(path)
	return path
}

func eventsOf(chain []node) []Event {
	events := make([]Event, 0, len(chain))
	for _, link := range chain {
		events = append(events, link.event)
	}
	return events
}
