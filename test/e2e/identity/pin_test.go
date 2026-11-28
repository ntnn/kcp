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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"

	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// pinnedAt accepts a binding whose APIExport is valid and whose bound resources
// pin the event at the position.
func pinnedAt(sequence int64) func(*apisv1alpha2.APIBinding) (bool, string) {
	return func(binding *apisv1alpha2.APIBinding) (bool, string) {
		if !conditions.IsTrue(binding, apisv1alpha2.APIExportValid) {
			return false, fmt.Sprintf("APIExportValid is not true: %v", conditions.Get(binding, apisv1alpha2.APIExportValid))
		}
		if len(binding.Status.BoundResources) == 0 {
			return false, "nothing is bound"
		}
		for _, bound := range binding.Status.BoundResources {
			if bound.IdentityPin == nil {
				return false, "a bound resource has no pin"
			}
			if bound.IdentityPin.Sequence != sequence {
				return false, fmt.Sprintf("the pin is at position %d, expected %d", bound.IdentityPin.Sequence, sequence)
			}
		}
		return true, ""
	}
}

// pinRefused accepts a binding that refuses the log of the identity of its APIExport.
func pinRefused(binding *apisv1alpha2.APIBinding) (bool, string) {
	reason := conditions.GetReason(binding, apisv1alpha2.APIExportValid)
	return reason == identityv1alpha1.PinRefusedReason, fmt.Sprintf("APIExportValid has reason %q", reason)
}

// TestPin covers the pin of F3 and S11: a binding pins the last event of the log it
// accepted, follows a log that extends the pin, and refuses an old copy of the log.
func TestPin(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	s := newShared(t)
	c := s.c
	inceptionDigest, err := identity.Digest(s.inception)
	require.NoError(t, err)

	t.Log("A binding pins the log head when it binds")
	bound := c.binding(t, s.consumers[0], "cowboys", pinnedAt(0))
	assert.Equal(t, inceptionDigest, bound.Status.BoundResources[0].IdentityPin.Digest)

	t.Log("F3: a rotation advances the pin of the bindings of every holder")
	c.requestRotation(t, s.first, "cowboys")
	rotated := c.export(t, s.first, "cowboys", hasEvents(2))
	head, err := identity.Digest(logOf(rotated).Events[1])
	require.NoError(t, err)
	for _, consumer := range s.consumers {
		bound = c.binding(t, consumer, "cowboys", pinnedAt(1))
		assert.Equal(t, head, bound.Status.BoundResources[0].IdentityPin.Digest)
	}

	firstCluster, secondCluster := c.clusterName(t, s.first), c.clusterName(t, s.second)
	// A holder restored from a backup has the log it had then. Only system:masters on
	// the shard of the holder can write a status.
	rootAdmin := newClientsFor(t, c.server, c.server.RootShardSystemMasterBaseConfig(t))
	rollBack := func(admin clients, cluster string) {
		t.Helper()
		admin.setLog(t, cluster, "cowboys", []identity.Event{s.inception})
	}

	t.Log("S11: one holder restored from a backup with a shorter log: the longer log stays")
	rollBack(c.shardAdmin(t, s.secondWS), secondCluster)
	c.export(t, s.second, "cowboys", hasEvents(2))
	c.never(t, s.second, "cowboys", func(export *apisv1alpha2.APIExport) bool {
		return len(logOf(export).Events) != 2 || !conditions.IsTrue(export, apisv1alpha2.APIExportIdentityValid)
	}, "the holder takes the longer log of the other holder back in")
	for _, consumer := range s.consumers {
		c.binding(t, consumer, "cowboys", pinnedAt(1))
	}

	t.Log("S11: every holder restored with the shorter log: the pinned bindings refuse it")
	// The second holder goes first: it would take the longer log back from the first.
	require.NoError(t, c.kcp.Cluster(s.second).ApisV1alpha2().APIExports().Delete(t.Context(), "cowboys", metav1.DeleteOptions{}))
	require.Eventually(t, func() bool {
		_, err := c.kcp.Cluster(s.second).ApisV1alpha2().APIExports().Get(t.Context(), "cowboys", metav1.GetOptions{})
		return apierrors.IsNotFound(err)
	}, wait.ForeverTestTimeout, pollInterval)
	// The replica of the deleted holder lingers in the cache for a moment and still
	// carries the longer log, which the first holder would take back in: roll back
	// until the shorter log stays.
	require.Eventually(t, func() bool {
		export, err := c.kcp.Cluster(s.first).ApisV1alpha2().APIExports().Get(t.Context(), "cowboys", metav1.GetOptions{})
		if err != nil {
			return false
		}
		if len(logOf(export).Events) != 1 {
			rollBack(rootAdmin, firstCluster)
			return false
		}
		binding, err := c.kcp.Cluster(s.consumers[0]).ApisV1alpha2().APIBindings().Get(t.Context(), "cowboys", metav1.GetOptions{})
		if err != nil {
			return false
		}
		refused, _ := pinRefused(binding)
		return refused
	}, wait.ForeverTestTimeout, 10*pollInterval, "the pinned binding refuses the shorter log")

	refused := c.binding(t, s.consumers[0], "cowboys", pinRefused)
	require.NotEmpty(t, refused.Status.BoundResources)
	assert.Equal(t, int64(1), refused.Status.BoundResources[0].IdentityPin.Sequence, "a refused binding keeps its pin")
	assert.Equal(t, head, refused.Status.BoundResources[0].IdentityPin.Digest)
	short := c.export(t, s.first, "cowboys", hasEvents(1))
	assert.Equal(t, s.hash, short.Status.IdentityHash, "the old copy is a log of the same identity, it verifies on its own")

	t.Log("A binding without a pin has nothing to compare with: it binds the old copy")
	fresh := c.newWorkspace(t)
	c.bind(t, fresh, s.first, "cowboys")
	c.binding(t, fresh, "cowboys", pinnedAt(0))

	t.Log("The log the binding accepted comes back: the binding follows again")
	rootAdmin.setLog(t, firstCluster, "cowboys", logOf(rotated).Events)
	c.binding(t, s.consumers[0], "cowboys", pinnedAt(1))
}
