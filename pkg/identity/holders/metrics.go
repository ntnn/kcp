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

package holders

import (
	"bytes"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/cache"

	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	apisv1alpha2informers "github.com/kcp-dev/sdk/client/informers/externalversions/apis/v1alpha2"
	cachev1alpha1informers "github.com/kcp-dev/sdk/client/informers/externalversions/cache/v1alpha1"

	"github.com/kcp-dev/kcp/pkg/identity"
	kcpmetrics "github.com/kcp-dev/kcp/pkg/server/metrics"
)

// recorder takes what the holders of a shard store about their identities.
type recorder interface {
	statementStored(identityHash string)
	transitionsStored(identityHash string, transitions int)
	certificationStored(identityHash string)
	recoveryStored(identityHash string)
	// invalidHolders changes the number of holders that may not serve their identity for the reason.
	invalidHolders(resource, reason string, delta int)
	// unverifiedAnchorHolders changes the number of holders whose identity has an unverified anchor.
	unverifiedAnchorHolders(resource string, delta int)
}

// shardMetrics records into the metrics of the shard.
type shardMetrics struct {
	shardName string
}

func (m shardMetrics) statementStored(identityHash string) {
	kcpmetrics.IncrementIdentityStatementsStored(m.shardName, identityHash)
}

func (m shardMetrics) transitionsStored(identityHash string, transitions int) {
	kcpmetrics.AddIdentityTransitionsStored(m.shardName, identityHash, transitions)
}

func (m shardMetrics) certificationStored(identityHash string) {
	kcpmetrics.IncrementIdentityCertificationsStored(m.shardName, identityHash)
}

func (m shardMetrics) recoveryStored(identityHash string) {
	kcpmetrics.IncrementIdentityRecoveriesStored(m.shardName, identityHash)
}

func (m shardMetrics) invalidHolders(resource, reason string, delta int) {
	kcpmetrics.AddIdentityInvalidHolders(m.shardName, resource, reason, delta)
}

func (m shardMetrics) unverifiedAnchorHolders(resource string, delta int) {
	kcpmetrics.AddIdentityUnverifiedAnchorHolders(m.shardName, resource, delta)
}

// ObserveAPIExports publishes metrics about the identities of the APIExports of this shard.
// It must be called before the informer is started.
func ObserveAPIExports(shardName string, local apisv1alpha2informers.APIExportClusterInformer) {
	observe(shardMetrics{shardName: shardName}, apiExportResource, adaptAPIExport, local.Informer())
}

// ObserveClusterCachedResources publishes metrics about the identities of the ClusterCachedResources of this shard.
// It must be called before the informer is started.
func ObserveClusterCachedResources(shardName string, local cachev1alpha1informers.ClusterCachedResourceClusterInformer) {
	observe(shardMetrics{shardName: shardName}, clusterCachedResourceResource, adaptClusterCachedResource, local.Informer())
}

// observe records what the holders of the informer store about their identities.
// What a holder has when it is first seen is not counted as stored: it was counted before a restart.
func observe(record recorder, resource string, adapt func(obj any) (identity.Holder, error), informer cache.SharedIndexInformer) {
	_, _ = informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			if holder, err := adapt(obj); err == nil {
				recordState(record, resource, holder, 1)
			}
		},
		UpdateFunc: func(oldObj, newObj any) {
			before, err := adapt(oldObj)
			if err != nil {
				return
			}
			after, err := adapt(newObj)
			if err != nil {
				return
			}
			recordState(record, resource, before, -1)
			recordState(record, resource, after, 1)
			recordStored(record, before, after)
		},
		DeleteFunc: func(obj any) {
			if holder, err := adapt(obj); err == nil {
				recordState(record, resource, holder, -1)
			}
		},
	})
}

// recordState adds the holder to, or with a negative delta takes it out of, the gauges its conditions put it in.
func recordState(record recorder, resource string, holder identity.Holder, delta int) {
	if valid := conditions.Get(holder, identityv1alpha1.IdentityValid); valid != nil && valid.Status == corev1.ConditionFalse {
		record.invalidHolders(resource, valid.Reason, delta)
	}
	if conditions.IsFalse(holder, identityv1alpha1.IdentityAnchorVerified) {
		record.unverifiedAnchorHolders(resource, delta)
	}
}

// recordStored counts what the holder stored about its identity between two of its states.
func recordStored(record recorder, before, after identity.Holder) {
	stored := after.IdentityStatus()
	if stored == nil {
		return
	}
	previous := before.IdentityStatus()
	if previous == nil || before.IdentityHash() != after.IdentityHash() {
		previous = &identityv1alpha1.HolderStatus{}
	}
	identityHash := after.IdentityHash()

	if stored.Current != nil && (previous.Current == nil || !bytes.Equal(previous.Current.Signature, stored.Current.Signature)) {
		record.statementStored(identityHash)
	}
	if transitions := len(stored.Chain) - len(previous.Chain); transitions > 0 {
		record.transitionsStored(identityHash, transitions)
	}
	if stored.Certification != nil && (previous.Certification == nil || !bytes.Equal(previous.Certification.Signature, stored.Certification.Signature)) {
		record.certificationStored(identityHash)
	}
	if stored.Recovery != nil && (previous.Recovery == nil || !bytes.Equal(previous.Recovery.Signature, stored.Recovery.Signature)) {
		record.recoveryStored(identityHash)
	}
}
