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
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"

	kcpkubernetesclientset "github.com/kcp-dev/client-go/kubernetes"
	"github.com/kcp-dev/logicalcluster/v3"
	adminv1alpha1 "github.com/kcp-dev/sdk/apis/admin/v1alpha1"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	tenancyv1alpha1 "github.com/kcp-dev/sdk/apis/tenancy/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	"github.com/kcp-dev/sdk/identity"
	kcptesting "github.com/kcp-dev/sdk/testing"
	kcptestinghelpers "github.com/kcp-dev/sdk/testing/helpers"

	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// shared is an identity two APIExports on different shards serve from one secret,
// each with a consumer. The test keeps a copy of the first next key.
type shared struct {
	c          clients
	hash       string
	first      logicalcluster.Path
	firstWS    *tenancyv1alpha1.Workspace
	second     logicalcluster.Path
	secondWS   *tenancyv1alpha1.Workspace
	consumers  [2]logicalcluster.Path
	consumerWS [2]*tenancyv1alpha1.Workspace
	inception  identity.Event
	// usedKey is the key the inception event commits to, copied before it was used.
	usedKey ed25519.PrivateKey
}

// newShared creates the two APIExports and their consumers on the shared server.
func newShared(t *testing.T) shared {
	t.Helper()
	return newSharedOn(t, newClients(t, kcptesting.SharedKcpServer(t)))
}

// newSharedOn creates the two APIExports and their consumers. With more than one shard
// the second APIExport lives on another shard than the first.
func newSharedOn(t *testing.T, c clients) shared {
	t.Helper()

	secondOptions := []kcptesting.UnprivilegedWorkspaceOption{}
	for _, shard := range c.server.ShardNames() {
		if shard != corev1alpha1.RootShard {
			secondOptions = append(secondOptions, kcptesting.WithShard(shard))
			break
		}
	}
	s := shared{c: c}
	s.first, s.firstWS = c.newWorkspaceOn(t, kcptesting.WithRootShard())
	s.second, s.secondWS = c.newWorkspaceOn(t, secondOptions...)
	for index := range s.consumers {
		s.consumers[index], s.consumerWS[index] = c.newWorkspaceOn(t)
	}

	c.installSchema(t, s.first)
	c.installSchema(t, s.second)
	c.createExport(t, s.first, "cowboys", nil)
	first := c.export(t, s.first, "cowboys", identityValid)
	s.hash = first.Status.IdentityHash
	s.inception = logOf(first).Events[0]

	secret := c.copySecret(t, s.first, s.second, "cowboys")
	keys, err := identity.ReadKeys(secret)
	require.NoError(t, err)
	usedKey, held := keys.Committed(stateOf(t, first).NextKeyDigests)
	require.True(t, held)
	s.usedKey = usedKey

	c.createExport(t, s.second, "cowboys", withSecret)
	second := c.export(t, s.second, "cowboys", identityValid)
	require.Equal(t, s.hash, second.Status.IdentityHash, "a copy of the secret is the same identity")

	c.bind(t, s.consumers[0], s.first, "cowboys")
	c.createCowboy(t, s.consumers[0], "luke")
	c.bind(t, s.consumers[1], s.second, "cowboys")
	c.createCowboy(t, s.consumers[1], "lucky")
	return s
}

// competingEvent returns a rotate event at position 1 signed by the used key:
// a second event at the position of the rotation of the first APIExport.
func (s shared) competingEvent(t *testing.T, members ...identityv1alpha1.HolderReference) identity.Event {
	t.Helper()
	previous, err := identity.Digest(s.inception)
	require.NoError(t, err)
	public, _ := s.usedKey.Public().(ed25519.PublicKey)
	next, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	named := make([]identity.HolderReference, 0, len(members))
	for _, member := range members {
		named = append(named, identity.ReferenceFromAPI(member))
	}
	event, err := identity.Sign(identity.Event{Rotate: &identity.Rotate{
		Version:        identity.FormatVersion,
		Algorithm:      identity.AlgorithmEd25519SHA256,
		Sequence:       1,
		Previous:       previous,
		PublicKey:      public,
		NextKeyDigests: []string{identity.KeyDigest(next)},
		Members:        named,
	}}, s.usedKey)
	require.NoError(t, err)
	return event
}

// fork makes the first APIExport rotate and writes a second event at the same position,
// signed with the copy of the used key, into the status of the second APIExport.
func (s shared) fork(t *testing.T) {
	t.Helper()
	c := s.c
	c.requestRotation(t, s.first, "cowboys")
	c.export(t, s.first, "cowboys", hasEvents(2))
	c.export(t, s.second, "cowboys", hasEvents(2))

	competing := s.competingEvent(t, c.reference(t, s.second, "cowboys"))
	c.shardAdmin(t, s.secondWS).setLog(t, c.clusterName(t, s.second), "cowboys", []identity.Event{s.inception, competing})
	c.export(t, s.first, "cowboys", forked)
	c.export(t, s.second, "cowboys", forked)
}

// forked accepts an APIExport that reports the fork and keeps the evidence.
func forked(export *apisv1alpha2.APIExport) (bool, string) {
	if ok, reason := hasReason(apisv1alpha2.APIExportIdentityValid, identityv1alpha1.ForkedReason)(export); !ok {
		return false, reason
	}
	if export.Status.Identity == nil || len(export.Status.Identity.Fork) != 2 {
		return false, "the status does not hold two competing events"
	}
	return len(export.Status.Identity.Log) == 1, fmt.Sprintf("the log has %d events, it must end before the fork", len(export.Status.Identity.Log))
}

// TestFork covers F11: two rotate events at one position invalidate the identity
// for every holder on every shard, and the evidence is kept in their status.
func TestFork(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	s := newShared(t)
	c := s.c
	firstVW := c.virtualWorkspace(t, s.first, "cowboys", s.consumerWS[0])
	secondVW := c.virtualWorkspace(t, s.second, "cowboys", s.consumerWS[1])

	t.Log("The first APIExport rotates")
	c.requestRotation(t, s.first, "cowboys")
	c.export(t, s.first, "cowboys", hasEvents(2))
	c.export(t, s.second, "cowboys", hasEvents(2))

	t.Log("A second event at the same position reaches the second APIExport")
	competing := s.competingEvent(t, c.reference(t, s.second, "cowboys"))
	c.shardAdmin(t, s.secondWS).setLog(t, c.clusterName(t, s.second), "cowboys", []identity.Event{s.inception, competing})

	t.Log("F11: both APIExports are invalid, on both shards, with the evidence in their status")
	first := c.export(t, s.first, "cowboys", forked)
	second := c.export(t, s.second, "cowboys", forked)
	assert.Equal(t, s.hash, first.Status.IdentityHash)
	assert.Equal(t, first.Status.Identity.Fork, second.Status.Identity.Fork, "both hold the same evidence")
	_, err := identity.Verify(s.hash, logOf(first), identity.Platform{})
	require.NoError(t, err, "the log with its evidence verifies: the fork is proven, not claimed")

	t.Log("F11: neither is served")
	for index, virtualWorkspace := range []struct {
		name   string
		client func() error
	}{
		{"first", func() error { _, err := cowboysThrough(t, firstVW); return err }},
		{"second", func() error { _, err := cowboysThrough(t, secondVW); return err }},
	} {
		require.Eventually(t, func() bool {
			return virtualWorkspace.client() != nil
		}, wait.ForeverTestTimeout, pollInterval, "the virtual workspace of the %s APIExport stops serving", virtualWorkspace.name)
		c.binding(t, s.consumers[index], "cowboys", func(binding *apisv1alpha2.APIBinding) (bool, string) {
			reason := conditions.GetReason(binding, apisv1alpha2.APIExportValid)
			return reason == identityv1alpha1.NotMemberReason, fmt.Sprintf("APIExportValid has reason %q", reason)
		})
	}

	t.Log("F11: the view of the identity says so")
	c.adminView(t, s.hash, func(entry *adminv1alpha1.APIIdentity) (bool, string) {
		valid := conditions.Get(entry, adminv1alpha1.APIIdentityValid)
		if valid == nil {
			return false, "the Valid condition is not set"
		}
		return valid.Reason == identityv1alpha1.ForkedReason, fmt.Sprintf("Valid has reason %q", valid.Reason)
	})

	t.Log("The shard counts the forked holder")
	series := `kcp_identity_holder_invalid{reason="` + identityv1alpha1.ForkedReason + `",resource="apiexports"`
	shardClient, err := kcpkubernetesclientset.NewForConfig(c.shardAdmin(t, s.secondWS).cfg)
	require.NoError(t, err)
	kcptestinghelpers.Eventually(t, func() (bool, string) {
		metrics, err := shardClient.RESTClient().Get().AbsPath("/metrics").DoRaw(t.Context())
		if err != nil {
			return false, err.Error()
		}
		for line := range strings.SplitSeq(string(metrics), "\n") {
			if value, found := strings.CutPrefix(line, series); found {
				return !strings.HasSuffix(value, " 0"), line
			}
		}
		return false, "no series " + series
	}, wait.ForeverTestTimeout, pollInterval)

	t.Log("A forked identity takes no rotation")
	c.requestRotation(t, s.first, "cowboys")
	c.never(t, s.first, "cowboys", func(export *apisv1alpha2.APIExport) bool {
		return len(logOf(export).Events) != 1
	}, "a forked log is not extended")

	t.Log("The consumers keep their instances")
	_, err = c.wildwest.WildwestV1alpha1().Cluster(s.consumers[0]).Cowboys("default").Get(t.Context(), "luke", metav1.GetOptions{})
	require.NoError(t, err)
}
