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
	"slices"
	"sync"

	"k8s.io/client-go/tools/cache"

	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
	"github.com/kcp-dev/sdk/identity"
)

// Notifier tells the controllers of every kind of holder that a holder of an identity
// changed. The log of an identity is merged from all its holders, whatever their kind
// and whichever shard they live on: a change of one is a change for the others.
type Notifier struct {
	// mu protects subscribers.
	mu          sync.RWMutex
	subscribers []func(hash string)
}

// NewNotifier returns a notifier without subscribers.
func NewNotifier() *Notifier {
	return &Notifier{}
}

// Subscribe registers a function that is called with the hash of an identity
// whenever one of its holders changed.
func (notifier *Notifier) Subscribe(changed func(hash string)) {
	notifier.mu.Lock()
	defer notifier.mu.Unlock()
	notifier.subscribers = append(notifier.subscribers, changed)
}

// Changed tells the subscribers that holder changed.
func (notifier *Notifier) Changed(holder identity.Holder) {
	notifier.mu.RLock()
	subscribers := slices.Clone(notifier.subscribers)
	notifier.mu.RUnlock()

	for _, hash := range Interest(holder) {
		for _, changed := range subscribers {
			changed(hash)
		}
	}
}

// EventHandler returns an informer event handler that tells the subscribers of every
// change of an APIExport or a ClusterCachedResource. Other objects are ignored.
func (notifier *Notifier) EventHandler() cache.ResourceEventHandlerFuncs {
	changed := func(obj any) {
		if final, isTombstone := obj.(cache.DeletedFinalStateUnknown); isTombstone {
			obj = final.Obj
		}
		switch object := obj.(type) {
		case *apisv1alpha2.APIExport:
			notifier.Changed(ForAPIExport(object))
		case *cachev1alpha1.ClusterCachedResource:
			notifier.Changed(ForClusterCachedResource(object))
		}
	}
	return cache.ResourceEventHandlerFuncs{
		AddFunc:    changed,
		UpdateFunc: func(_, obj any) { changed(obj) },
		DeleteFunc: changed,
	}
}

// Serves tells whether holder is a member of the identity its status claims, as the
// verified log of that identity has it. A holder without an identity hash serves nothing.
func Serves(resolver *identity.Resolver, holder identity.Holder) (bool, error) {
	hash := holder.IdentityHash()
	if hash == "" {
		return false, nil
	}
	resolution, err := resolver.Resolve(hash)
	if err != nil {
		return false, err
	}
	return resolution.Valid() && resolution.IsMember(holder.Reference()), nil
}

// Interest returns the hashes of the identities a holder must be reconciled for when
// their log changes: the one it holds and the one it joins. It selects what to
// reconcile and proves nothing about either.
func Interest(holder identity.Holder) []string {
	var hashes []string
	for _, hash := range []string{holder.IdentityHash(), holder.Spec().Hash} {
		if hash != "" && !slices.Contains(hashes, hash) {
			hashes = append(hashes, hash)
		}
	}
	return hashes
}
