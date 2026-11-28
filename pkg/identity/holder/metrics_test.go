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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/component-base/metrics/legacyregistry"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	"github.com/kcp-dev/sdk/identity"
)

// metricValue returns the value of the series of the metric with the labels, zero without one.
func metricValue(t *testing.T, name string, labels map[string]string) float64 {
	t.Helper()
	families, err := legacyregistry.DefaultGatherer.Gather()
	require.NoError(t, err)
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, metric := range family.GetMetric() {
			found := map[string]string{}
			for _, label := range metric.GetLabel() {
				found[label.GetName()] = label.GetValue()
			}
			if !assert.ObjectsAreEqual(labels, found) {
				continue
			}
			if metric.GetGauge() != nil {
				return metric.GetGauge().GetValue()
			}
			return metric.GetCounter().GetValue()
		}
	}
	return 0
}

// exportWith returns an APIExport holder whose log has the events, the last recoveries
// of them recovery events.
func exportWith(events, recoveries int, mutate func(*apisv1alpha2.APIExport)) identity.Holder {
	export := &apisv1alpha2.APIExport{ObjectMeta: metav1.ObjectMeta{
		Name:        "widgets",
		Annotations: map[string]string{logicalcluster.AnnotationKey: "provider"},
	}}
	export.Status.IdentityHash = "hash"
	if events > 0 {
		export.Status.Identity = &identityv1alpha1.HolderStatus{}
		for position := range events {
			event := identityv1alpha1.Event{Rotate: &identityv1alpha1.RotateEvent{}}
			if position >= events-recoveries {
				event = identityv1alpha1.Event{Recovery: &identityv1alpha1.RecoveryEvent{}}
			}
			export.Status.Identity.Log = append(export.Status.Identity.Log, event)
		}
	}
	if mutate != nil {
		mutate(export)
	}
	return ForAPIExport(export)
}

//
//nolint:paralleltest // The metrics are process wide; the steps build on one another.
func TestObserveMetrics(t *testing.T) {
	const shard = "metrics-shard"
	series := map[string]string{"shard": shard, "resource": "apiexports"}
	reason := func(reason string) map[string]string {
		return map[string]string{"shard": shard, "resource": "apiexports", "reason": reason}
	}
	logSeries := map[string]string{
		"shard": shard, "identity": "hash", "resource": "apiexports", "cluster": "provider", "name": "widgets",
	}
	notMember := func(export *apisv1alpha2.APIExport) {
		conditions.MarkFalse(export, apisv1alpha2.APIExportIdentityValid, identityv1alpha1.NotMemberReason,
			conditionsv1alpha1.ConditionSeverityError, "")
	}
	forked := func(export *apisv1alpha2.APIExport) {
		conditions.MarkFalse(export, apisv1alpha2.APIExportIdentityValid, identityv1alpha1.ForkedReason,
			conditionsv1alpha1.ConditionSeverityError, "")
	}
	uncertified := func(export *apisv1alpha2.APIExport) {
		conditions.MarkFalse(export, identityv1alpha1.LogVerified, identityv1alpha1.LogUncertifiedReason,
			conditionsv1alpha1.ConditionSeverityWarning, "")
	}

	// A holder that is added brings its events with it: they are not counted.
	added := exportWith(2, 0, uncertified)
	ObserveMetrics(shard, nil, added)
	assert.Zero(t, metricValue(t, "kcp_identity_events_total", series))
	assert.InDelta(t, 1, metricValue(t, "kcp_identity_holder_unverified", series), 0)

	// Two events more, one of them a recovery; the log is certified.
	recovered := exportWith(4, 1, nil)
	ObserveMetrics(shard, added, recovered)
	assert.InDelta(t, 2, metricValue(t, "kcp_identity_events_total", series), 0)
	assert.InDelta(t, 1, metricValue(t, "kcp_identity_recoveries_total", series), 0)
	assert.Zero(t, metricValue(t, "kcp_identity_holder_unverified", series))

	// The reason of an invalid holder moves with the condition.
	removed := exportWith(4, 1, notMember)
	ObserveMetrics(shard, recovered, removed)
	assert.InDelta(t, 1, metricValue(t, "kcp_identity_holder_invalid", reason(identityv1alpha1.NotMemberReason)), 0)
	fork := exportWith(4, 1, forked)
	ObserveMetrics(shard, removed, fork)
	assert.Zero(t, metricValue(t, "kcp_identity_holder_invalid", reason(identityv1alpha1.NotMemberReason)))
	assert.InDelta(t, 1, metricValue(t, "kcp_identity_holder_invalid", reason(identityv1alpha1.ForkedReason)), 0)
	assert.InDelta(t, 2, metricValue(t, "kcp_identity_events_total", series), 0, "no events were added")

	// The length of a log is only published close to its limit.
	assert.Zero(t, metricValue(t, "kcp_identity_log_events", logSeries))
	threshold := identity.MaxEvents * logEventsPublishedPercent / percent
	if threshold*percent < identity.MaxEvents*logEventsPublishedPercent {
		threshold++
	}
	almost := exportWith(threshold-1, 0, nil)
	ObserveMetrics(shard, fork, almost)
	assert.Zero(t, metricValue(t, "kcp_identity_log_events", logSeries))
	assert.Zero(t, metricValue(t, "kcp_identity_holder_invalid", reason(identityv1alpha1.ForkedReason)))
	long := exportWith(threshold, 0, nil)
	ObserveMetrics(shard, almost, long)
	assert.InDelta(t, threshold, metricValue(t, "kcp_identity_log_events", logSeries), 0)
	assert.InDelta(t, identity.MaxEvents, metricValue(t, "kcp_identity_log_event_limit", logSeries), 0)

	// A deleted holder leaves no gauge behind.
	gone := exportWith(threshold, 0, func(export *apisv1alpha2.APIExport) {
		notMember(export)
		uncertified(export)
	})
	ObserveMetrics(shard, long, gone)
	ObserveMetrics(shard, gone, nil)
	assert.Zero(t, metricValue(t, "kcp_identity_log_events", logSeries))
	assert.Zero(t, metricValue(t, "kcp_identity_holder_invalid", reason(identityv1alpha1.NotMemberReason)))
	assert.Zero(t, metricValue(t, "kcp_identity_holder_unverified", series))
}
