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

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/cache"

	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
)

func TestInterest(t *testing.T) {
	t.Parallel()

	joining := newExport("provider", "joining")
	joining.Spec.Identity = &apisv1alpha2.Identity{}
	joining.Spec.Identity.Hash = "joined"
	joined := newExport("provider", "joined")
	joined.Spec.Identity = &apisv1alpha2.Identity{}
	joined.Spec.Identity.Hash = "held"
	joined.Status.IdentityHash = "held"
	holding := newExport("provider", "holding")
	holding.Status.IdentityHash = "held"
	moved := newExport("provider", "moved")
	moved.Spec.Identity = &apisv1alpha2.Identity{}
	moved.Spec.Identity.Hash = "joined"
	moved.Status.IdentityHash = "held"

	cases := map[string]struct {
		export   *apisv1alpha2.APIExport
		expected []string
	}{
		"neither holding nor joining": {
			export: newExport("provider", "widgets"),
		},
		"holding": {
			export:   holding,
			expected: []string{"held"},
		},
		"joining": {
			export:   joining,
			expected: []string{"joined"},
		},
		"joined": {
			export:   joined,
			expected: []string{"held"},
		},
		"holding one identity and naming another": {
			export:   moved,
			expected: []string{"held", "joined"},
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, cas.expected, Interest(ForAPIExport(cas.export)))
		})
	}
}

func TestNotifier(t *testing.T) {
	t.Parallel()

	export := newExport("provider", "widgets")
	export.Status.IdentityHash = "export"
	resource := &cachev1alpha1.ClusterCachedResource{}
	resource.Status.IdentityHash = "resource"

	notifier := NewNotifier()
	var first, second []string
	notifier.Subscribe(func(hash string) { first = append(first, hash) })
	notifier.Subscribe(func(hash string) { second = append(second, hash) })
	handler := notifier.EventHandler()

	handler.OnAdd(export, false)
	handler.OnUpdate(nil, resource)
	handler.OnDelete(cache.DeletedFinalStateUnknown{Obj: export})
	handler.OnDelete(resource)
	handler.OnAdd(&corev1.Secret{}, false)
	handler.OnAdd(newExport("provider", "no identity"), false)

	expected := []string{"export", "resource", "export", "resource"}
	assert.Equal(t, expected, first, "every subscriber hears of every holder that changed, of any kind")
	assert.Equal(t, expected, second)
}
