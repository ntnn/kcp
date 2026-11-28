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
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
	kcpfake "github.com/kcp-dev/sdk/client/clientset/versioned/cluster/fake"
	kcpinformers "github.com/kcp-dev/sdk/client/informers/externalversions"

	"github.com/kcp-dev/kcp/pkg/identity"
)

const (
	eventuallyTimeout = 10 * time.Second
	eventuallyTick    = 10 * time.Millisecond
)

func exportWithHash(cluster, name, hash string) *apisv1alpha2.APIExport {
	return &apisv1alpha2.APIExport{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Annotations: map[string]string{logicalcluster.AnnotationKey: cluster},
		},
		Status: apisv1alpha2.APIExportStatus{IdentityHash: hash},
	}
}

func resourceWithHash(cluster, name, hash string) *cachev1alpha1.ClusterCachedResource {
	return &cachev1alpha1.ClusterCachedResource{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Annotations: map[string]string{logicalcluster.AnnotationKey: cluster},
		},
		Status: cachev1alpha1.ClusterCachedResourceStatus{IdentityHash: hash},
	}
}

// announcements collects the identity hashes a resolver announces. Informers announce from several goroutines.
type announcements struct {
	mu     sync.Mutex
	hashes []string
}

func (a *announcements) subscribe(resolver *identity.Resolver) {
	resolver.Subscribe(func(identityHash string) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.hashes = append(a.hashes, identityHash)
	})
}

func (a *announcements) all() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.hashes)
}

func TestRegisterAPIExports(t *testing.T) {
	t.Parallel()

	owner := exportWithHash("cluster-a", "owner", "abc")
	replicated := exportWithHash("cluster-b", "replicated", "abc")
	other := exportWithHash("cluster-c", "other", "def")

	t.Run("holders are listed from this shard and from the cache server", func(t *testing.T) {
		t.Parallel()

		local := kcpinformers.NewSharedInformerFactory(kcpfake.NewClientset(owner, other), 0)
		global := kcpinformers.NewSharedInformerFactory(kcpfake.NewClientset(owner, replicated), 0)

		resolver := identity.NewResolver(nil)
		announced := &announcements{}
		announced.subscribe(resolver)
		RegisterAPIExports(resolver, local.Apis().V1alpha2().APIExports(), global.Apis().V1alpha2().APIExports())

		_, err := resolver.Holders("abc")
		require.ErrorIs(t, err, identity.ErrNotSynced, "holders are not listed before both informers are synced")

		local.Start(t.Context().Done())
		global.Start(t.Context().Done())
		local.WaitForCacheSync(t.Context().Done())
		global.WaitForCacheSync(t.Context().Done())

		holders, err := resolver.Holders("abc")
		require.NoError(t, err)
		require.Len(t, holders, 2, "the export on this shard is listed once although the cache server has it too")
		assert.Equal(t, APIExportReference("cluster-a", "owner"), holders[0].Reference)
		assert.Equal(t, APIExportReference("cluster-b", "replicated"), holders[1].Reference)

		assert.Eventually(t, func() bool {
			return len(announced.all()) >= 4
		}, eventuallyTimeout, eventuallyTick, "every export of both informers is announced")
		assert.Contains(t, announced.all(), "abc")
		assert.Contains(t, announced.all(), "def")
	})

	t.Run("a process with the informer of the cache server only", func(t *testing.T) {
		t.Parallel()

		global := kcpinformers.NewSharedInformerFactory(kcpfake.NewClientset(owner, replicated), 0)
		resolver := identity.NewResolver(nil)
		RegisterAPIExports(resolver, nil, global.Apis().V1alpha2().APIExports())

		global.Start(t.Context().Done())
		global.WaitForCacheSync(t.Context().Done())

		holders, err := resolver.Holders("abc")
		require.NoError(t, err)
		assert.Len(t, holders, 2)
	})
}

func TestRegisterClusterCachedResources(t *testing.T) {
	t.Parallel()

	local := kcpinformers.NewSharedInformerFactory(kcpfake.NewClientset(resourceWithHash("cluster-a", "owner", "abc")), 0)
	global := kcpinformers.NewSharedInformerFactory(kcpfake.NewClientset(resourceWithHash("cluster-b", "replicated", "abc"), resourceWithHash("cluster-c", "unset", "")), 0)

	resolver := identity.NewResolver(nil)
	RegisterClusterCachedResources(resolver, local.Cache().V1alpha1().ClusterCachedResources(), global.Cache().V1alpha1().ClusterCachedResources())

	local.Start(t.Context().Done())
	global.Start(t.Context().Done())
	local.WaitForCacheSync(t.Context().Done())
	global.WaitForCacheSync(t.Context().Done())

	holders, err := resolver.Holders("abc")
	require.NoError(t, err)
	require.Len(t, holders, 2)
	assert.Equal(t, ClusterCachedResourceReference("cluster-a", "owner"), holders[0].Reference)
	assert.Equal(t, ClusterCachedResourceReference("cluster-b", "replicated"), holders[1].Reference)
}

func TestIdentityHashOf(t *testing.T) {
	t.Parallel()

	export := exportWithHash("cluster-a", "owner", "abc")

	cases := map[string]struct {
		expected string
		obj      any
	}{
		"holder":                      {"abc", export},
		"tombstone of a holder":       {"abc", cache.DeletedFinalStateUnknown{Obj: export}},
		"object of another type":      {"", "export"},
		"tombstone of something else": {"", cache.DeletedFinalStateUnknown{Obj: "export"}},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, cas.expected, identityHashOf(adaptAPIExport, cas.obj))
		})
	}
}
