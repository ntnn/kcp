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

package apiidentity

import (
	"crypto/ed25519"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"

	adminv1alpha1 "github.com/kcp-dev/sdk/apis/admin/v1alpha1"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/identity/holders"
)

// signedIdentity builds the exports of one identity with signed statuses.
type signedIdentity struct {
	t *testing.T

	hash   string
	master ed25519.PrivateKey
	record identity.Record
}

// newSignedIdentity returns a native identity, or with a hash a legacy identity with that hash.
func newSignedIdentity(t *testing.T, legacyHash string) *signedIdentity {
	t.Helper()

	master, err := identity.GenerateMasterKey()
	require.NoError(t, err)
	signed := &signedIdentity{
		t:      t,
		hash:   legacyHash,
		master: master,
		record: identity.Record{Anchor: identity.PublicKey(master)},
	}
	if legacyHash == "" {
		signed.hash = identity.NativeHash(identity.PublicKey(master))
	}
	return signed
}

// sign returns a statement of the master key.
func (signed *signedIdentity) sign(generation int64, members ...*apisv1alpha2.APIExport) identity.SignedStatement {
	signed.t.Helper()

	references := make([]identity.HolderReference, 0, len(members))
	for _, member := range members {
		references = append(references, holders.APIExport{APIExport: member}.Reference())
	}
	statement, err := identity.SignStatement(signed.master, identity.Statement{
		Version:      identity.FormatVersion,
		Algorithm:    identity.Algorithm,
		IdentityHash: signed.hash,
		Generation:   generation,
		MasterKey:    identity.PublicKey(signed.master),
		Members:      references,
	})
	require.NoError(signed.t, err)
	return statement
}

// export returns an export that claims the identity and stores the record of the identity.
// With keyHolder it also publishes a possession proof.
func (signed *signedIdentity) export(cluster, name string, createdMinutes int, keyHolder bool) *apisv1alpha2.APIExport {
	signed.t.Helper()

	claimant := export(cluster, name, signed.hash, createdMinutes)
	claimant.Status.Identity = &identityv1alpha1.HolderStatus{}
	identity.StoreRecord(claimant.Status.Identity, signed.record)
	if keyHolder {
		proof, err := identity.SignPossession(signed.master, signed.hash, holders.APIExport{APIExport: claimant}.Reference())
		require.NoError(signed.t, err)
		claimant.Status.Identity.PossessionProof = new(identity.PossessionProofToAPI(proof))
	}
	return claimant
}

func requireCondition(t *testing.T, entry *adminv1alpha1.APIIdentity, conditionType conditionsv1alpha1.ConditionType, status corev1.ConditionStatus, reason string) {
	t.Helper()

	condition := conditions.Get(entry, conditionType)
	require.NotNil(t, condition, "condition %s is missing", conditionType)
	assert.Equal(t, status, condition.Status, "condition %s", conditionType)
	assert.Equal(t, reason, condition.Reason, "condition %s", conditionType)
}

func TestProjectSigned(t *testing.T) {
	t.Parallel()

	t.Run("no exports, no entry", func(t *testing.T) {
		t.Parallel()

		assert.Nil(t, ProjectSigned(hashA, nil, IsCoreExport, nil))
	})

	t.Run("the export with the master key owns although another claims the identity longer", func(t *testing.T) {
		t.Parallel()

		signed := newSignedIdentity(t, "")
		older := signed.export("ws-a", "claimant", 1, false)
		owner := signed.export("ws-b", "owner", 5, true)

		entry := ProjectSigned(signed.hash, []*apisv1alpha2.APIExport{older, owner}, IsCoreExport, nil)

		require.NotNil(t, entry)
		assert.Equal(t, ref("ws-b", "owner"), entry.Status.Owner)
		assert.Empty(t, entry.Status.Holders, "S1: an export that only claims the identity is no holder")
		assert.Nil(t, conditions.Get(entry, adminv1alpha1.APIIdentityShared))
		requireCondition(t, entry, adminv1alpha1.APIIdentityValid, corev1.ConditionTrue, "")
		requireCondition(t, entry, adminv1alpha1.APIIdentityAnchorVerified, corev1.ConditionTrue, "")
		assert.Equal(t, owner.CreationTimestamp, entry.CreationTimestamp)
		assert.Equal(t, "owner", entry.Labels[adminv1alpha1.APIIdentityOwnerLabel])
	})

	t.Run("named exports are holders, oldest first", func(t *testing.T) {
		t.Parallel()

		signed := newSignedIdentity(t, "")
		young := export("ws-c", "young", signed.hash, 9)
		old := export("ws-a", "old", signed.hash, 1)
		signed.record.Current = new(signed.sign(1, young, old))
		owner := signed.export("ws-b", "owner", 5, true)
		intruder := signed.export("ws-x", "intruder", 0, false)

		entry := ProjectSigned(signed.hash, []*apisv1alpha2.APIExport{young, intruder, owner, old}, IsCoreExport, nil)

		assert.Equal(t, ref("ws-b", "owner"), entry.Status.Owner, "the export with the master key owns although a named export is older")
		require.Len(t, entry.Status.Holders, 2)
		assert.Equal(t, ref("ws-a", "old"), entry.Status.Holders[0].ExportReference)
		assert.Equal(t, ref("ws-c", "young"), entry.Status.Holders[1].ExportReference)
		assert.True(t, conditions.IsTrue(entry, adminv1alpha1.APIIdentityShared))
	})

	t.Run("of two exports with the master key the oldest owns", func(t *testing.T) {
		t.Parallel()

		signed := newSignedIdentity(t, hashA)
		second := signed.export("ws-a", "second", 5, true)
		first := signed.export("ws-b", "first", 1, true)

		entry := ProjectSigned(hashA, []*apisv1alpha2.APIExport{second, first}, IsCoreExport, nil)

		assert.Equal(t, ref("ws-b", "first"), entry.Status.Owner)
		require.Len(t, entry.Status.Holders, 1)
		assert.Equal(t, ref("ws-a", "second"), entry.Status.Holders[0].ExportReference)
		requireCondition(t, entry, adminv1alpha1.APIIdentityAnchorVerified, corev1.ConditionFalse, adminv1alpha1.APIIdentityAnchorUnverifiedReason)
	})

	t.Run("with the master key outside of kcp the oldest export that may serve owns", func(t *testing.T) {
		t.Parallel()

		signed := newSignedIdentity(t, "")
		young := export("ws-c", "young", signed.hash, 9)
		old := export("ws-a", "old", signed.hash, 3)
		signed.record.Current = new(signed.sign(1, young, old))
		publisher := signed.export("ws-b", "publisher", 1, false)

		entry := ProjectSigned(signed.hash, []*apisv1alpha2.APIExport{young, publisher, old}, IsCoreExport, nil)

		assert.Equal(t, ref("ws-a", "old"), entry.Status.Owner)
		require.Len(t, entry.Status.Holders, 1)
		assert.Equal(t, ref("ws-c", "young"), entry.Status.Holders[0].ExportReference)
	})

	// F8
	t.Run("two statements with one generation: nobody holds, the entry says why", func(t *testing.T) {
		t.Parallel()

		signed := newSignedIdentity(t, "")
		named := export("ws-c", "named", signed.hash, 9)
		signed.record.Evidence = []identity.SignedStatement{signed.sign(1, named), signed.sign(1)}
		owner := signed.export("ws-b", "owner", 5, true)

		entry := ProjectSigned(signed.hash, []*apisv1alpha2.APIExport{named, owner}, IsCoreExport, nil)

		assert.Equal(t, ref("ws-b", "owner"), entry.Status.Owner, "the oldest export stands in as owner")
		assert.Empty(t, entry.Status.Holders)
		requireCondition(t, entry, adminv1alpha1.APIIdentityValid, corev1.ConditionFalse, string(identity.ReasonStatementConflict))
		assert.Nil(t, conditions.Get(entry, adminv1alpha1.APIIdentityAnchorVerified))
	})

	t.Run("no export publishes an anchor", func(t *testing.T) {
		t.Parallel()

		entry := ProjectSigned(hashA, []*apisv1alpha2.APIExport{export("ws-a", "claimant", hashA, 1)}, IsCoreExport, nil)

		assert.Equal(t, ref("ws-a", "claimant"), entry.Status.Owner)
		requireCondition(t, entry, adminv1alpha1.APIIdentityValid, corev1.ConditionFalse, adminv1alpha1.APIIdentityUnknownReason)
	})

	t.Run("a certification of a platform key verifies the anchor of a legacy identity", func(t *testing.T) {
		t.Parallel()

		platform, err := identity.GenerateMasterKey()
		require.NoError(t, err)
		signed := newSignedIdentity(t, hashA)
		certification, err := identity.SignCertification(platform, hashA, identity.PublicKey(signed.master))
		require.NoError(t, err)
		signed.record.Certification = &certification
		owner := signed.export("ws-b", "owner", 5, true)

		certified := ProjectSigned(hashA, []*apisv1alpha2.APIExport{owner}, IsCoreExport, []ed25519.PublicKey{identity.PublicKey(platform)})
		requireCondition(t, certified, adminv1alpha1.APIIdentityAnchorVerified, corev1.ConditionTrue, "")

		withoutPlatformKey := ProjectSigned(hashA, []*apisv1alpha2.APIExport{owner}, IsCoreExport, nil)
		requireCondition(t, withoutPlatformKey, adminv1alpha1.APIIdentityAnchorVerified, corev1.ConditionFalse, adminv1alpha1.APIIdentityAnchorUnverifiedReason)
	})

	t.Run("core identity", func(t *testing.T) {
		t.Parallel()

		signed := newSignedIdentity(t, "")
		owner := signed.export("root", "tenancy.kcp.io", 1, true)

		entry := ProjectSigned(signed.hash, []*apisv1alpha2.APIExport{owner}, IsCoreExport, nil)
		assert.True(t, entry.Status.Core)
	})
}

func TestProjector_UseStatements(t *testing.T) {
	t.Parallel()

	signed := newSignedIdentity(t, "")
	older := signed.export("ws-a", "claimant", 1, false)
	owner := signed.export("ws-b", "owner", 5, true)

	plain := NewProjector(IsCoreExport)
	plain.OnAdd(older, false)
	plain.OnAdd(owner, false)
	entry, found := plain.Get(signed.hash)
	require.True(t, found)
	assert.Equal(t, ref("ws-a", "claimant"), entry.Status.Owner, "without statements the oldest export owns")

	withStatements := NewProjector(IsCoreExport)
	withStatements.UseStatements(nil)
	withStatements.OnAdd(older, false)
	withStatements.OnAdd(owner, false)
	entry, found = withStatements.Get(signed.hash)
	require.True(t, found)
	assert.Equal(t, ref("ws-b", "owner"), entry.Status.Owner, "with statements the export with the master key owns")
}
