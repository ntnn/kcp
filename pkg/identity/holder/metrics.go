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

package holder

import (
	corev1 "k8s.io/api/core/v1"

	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	"github.com/kcp-dev/sdk/identity"

	kcpmetrics "github.com/kcp-dev/kcp/pkg/server/metrics"
)

const (
	// logEventsPublishedPercent is the share of identity.MaxEvents from which
	// the length of a log is published per holder.
	logEventsPublishedPercent = 90
	percent                   = 100
)

// observed is what the metrics tell of one holder.
type observed struct {
	hash       string
	events     int
	recoveries int
	// invalidReason is the reason the holder does not serve its identity, empty when it does
	// or when that is not known yet.
	invalidReason string
	unverified    bool
}

// observe reads what the metrics tell of the holder. A nil holder is the zero value.
func observe(holder identity.Holder) observed {
	if holder == nil {
		return observed{}
	}
	seen := observed{hash: holder.IdentityHash()}
	if status := holder.Status(); status != nil {
		seen.events = len(status.Log)
		for _, event := range status.Log {
			if event.Recovery != nil {
				seen.recoveries++
			}
		}
	}
	target := holder.Conditions()
	if valid := conditions.Get(target, holder.ValidCondition()); valid != nil && valid.Status == corev1.ConditionFalse {
		seen.invalidReason = valid.Reason
	}
	seen.unverified = conditions.IsFalse(target, identityv1alpha1.LogVerified)
	return seen
}

// publishesLogEvents tells whether a log of that many events is published per holder.
func publishesLogEvents(events int) bool {
	return events*percent >= identity.MaxEvents*logEventsPublishedPercent
}

// ObserveMetrics publishes what changed of a holder on this shard.
// previous is nil for a holder that was added, current for one that was deleted.
// At least one of them is set.
func ObserveMetrics(shardName string, previous, current identity.Holder) {
	before, after := observe(previous), observe(current)
	reference := current
	if reference == nil {
		reference = previous
	}
	ref := reference.Reference()

	// A holder that is added brings the events it took in before this process saw it.
	if previous != nil && after.events > before.events {
		kcpmetrics.AddIdentityEvents(shardName, ref.Resource, after.events-before.events, max(after.recoveries-before.recoveries, 0))
	}

	if before.invalidReason != after.invalidReason {
		if before.invalidReason != "" {
			kcpmetrics.DecrementIdentityHolderInvalid(shardName, ref.Resource, before.invalidReason)
		}
		if after.invalidReason != "" {
			kcpmetrics.IncrementIdentityHolderInvalid(shardName, ref.Resource, after.invalidReason)
		}
	}

	if before.unverified != after.unverified {
		if after.unverified {
			kcpmetrics.IncrementIdentityHolderUnverified(shardName, ref.Resource)
		} else {
			kcpmetrics.DecrementIdentityHolderUnverified(shardName, ref.Resource)
		}
	}

	if publishesLogEvents(before.events) && (before.hash != after.hash || !publishesLogEvents(after.events)) {
		kcpmetrics.DeleteIdentityLogEvents(shardName, before.hash, ref.Resource, ref.Cluster, ref.Name)
	}
	if publishesLogEvents(after.events) {
		kcpmetrics.SetIdentityLogEvents(shardName, after.hash, ref.Resource, ref.Cluster, ref.Name, after.events, identity.MaxEvents)
	}
}
