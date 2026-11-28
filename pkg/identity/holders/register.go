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
	"k8s.io/client-go/tools/cache"

	kcpcache "github.com/kcp-dev/apimachinery/v2/pkg/cache"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/indexers"
)

// clusterInformer is the part of a generated cluster informer the registration needs.
type clusterInformer interface {
	Informer() kcpcache.ScopeableSharedIndexInformer
}

// informerOf returns the shared informer of a cluster informer, nil for a nil cluster informer.
func informerOf(informer clusterInformer) cache.SharedIndexInformer {
	if informer == nil {
		return nil
	}
	return informer.Informer()
}

// register makes the holders of one kind known to the resolver.
// It adds the identity index to every informer, lists holders from them once all are synced
// and tells the resolver when a holder changes.
// A nil informer is left out.
func register(resolver *identity.Resolver, kind, indexName string, index cache.IndexFunc, adapt func(obj any) (identity.Holder, error), local, global cache.SharedIndexInformer) {
	var indexersOf [2]cache.Indexer
	var synced []func() bool
	for i, informer := range []cache.SharedIndexInformer{local, global} {
		if informer == nil {
			continue
		}
		indexers.AddIfNotPresentOrDie(informer.GetIndexer(), cache.Indexers{indexName: index})
		indexersOf[i] = informer.GetIndexer()
		synced = append(synced, informer.HasSynced)

		_, _ = informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
			AddFunc: func(obj any) {
				resolver.Changed(identityHashOf(adapt, obj))
			},
			UpdateFunc: func(oldObj, newObj any) {
				before, after := identityHashOf(adapt, oldObj), identityHashOf(adapt, newObj)
				resolver.Changed(after)
				if before != after {
					resolver.Changed(before)
				}
			},
			DeleteFunc: func(obj any) {
				resolver.Changed(identityHashOf(adapt, obj))
			},
		})
	}

	resolver.Register(kind, identity.WhenSynced(
		identity.IndexedHolders(indexersOf[0], indexersOf[1], indexName, adapt),
		synced...,
	))
}

// identityHashOf returns the identity hash of an object from an informer, empty when it is no holder.
func identityHashOf(adapt func(obj any) (identity.Holder, error), obj any) string {
	holder, err := adapt(obj)
	if err != nil {
		return ""
	}
	return holder.IdentityHash()
}
