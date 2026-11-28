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
	"context"
	"crypto/ed25519"
	"encoding/json"
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
)

const testSecretNamespace = "kcp-system"

// world is every holder and every secret of a test, and a reconciler over them.
// A change to a holder is visible to the others at once, as if it were written and replicated.
type world struct {
	t   *testing.T
	fix fixture

	holders []*fakeHolder
	secrets map[string]*corev1.Secret
	// generated are the keys the reconciler asked for, in order.
	generated []ed25519.PrivateKey
	// seed is the seed of the next generated key.
	seed byte

	reconciler *Reconciler
}

func newWorld(t *testing.T) *world {
	t.Helper()

	w := &world{
		t:       t,
		fix:     newFixture(t),
		secrets: map[string]*corev1.Secret{},
		seed:    50,
	}
	reconciler, err := NewReconciler(ReconcilerOptions{
		SecretNamespace: testSecretNamespace,
		GetSecret: func(_ context.Context, cluster logicalcluster.Name, namespace, name string) (*corev1.Secret, error) {
			secret, found := w.secrets[secretKey(cluster.String(), namespace, name)]
			if !found {
				return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, name)
			}
			return secret, nil
		},
		CreateSecret: func(_ context.Context, cluster logicalcluster.Path, secret *corev1.Secret) error {
			key := secretKey(cluster.String(), secret.Namespace, secret.Name)
			if _, found := w.secrets[key]; found {
				return apierrors.NewAlreadyExists(schema.GroupResource{Resource: "secrets"}, secret.Name)
			}
			w.secrets[key] = secret.DeepCopy()
			return nil
		},
		UpdateSecret: func(_ context.Context, cluster logicalcluster.Path, secret *corev1.Secret) error {
			w.secrets[secretKey(cluster.String(), secret.Namespace, secret.Name)] = secret.DeepCopy()
			return nil
		},
		EnsureNamespace: func(context.Context, logicalcluster.Name) {},
		Holders: func(identityHash string) ([]Published, error) {
			var published []Published
			for _, holder := range w.holders {
				if holder.hash == identityHash {
					published = append(published, Publish(holder))
				}
			}
			return published, nil
		},
		PlatformKeys: w.fix.platformKeys(),
		GenerateKey: func() (ed25519.PrivateKey, error) {
			_, key := testKey(t, w.seed)
			w.seed++
			w.generated = append(w.generated, key)
			return key, nil
		},
	})
	require.NoError(t, err)
	w.reconciler = reconciler
	return w
}

func secretKey(cluster, namespace, name string) string {
	return cluster + "|" + namespace + "/" + name
}

// add puts a holder of the test kind into the world.
func (w *world) add(cluster, name string) *fakeHolder {
	w.t.Helper()

	holder := &fakeHolder{reference: testHolder(cluster, name)}
	holder.Name = name
	w.holders = append(w.holders, holder)
	return holder
}

// remove takes a holder out of the world, as if it were deleted.
func (w *world) remove(holder *fakeHolder) {
	for i, kept := range w.holders {
		if kept == holder {
			w.holders = append(w.holders[:i], w.holders[i+1:]...)
			return
		}
	}
}

// legacySecret stores a secret with a legacy key for the holder and points the holder at it.
func (w *world) legacySecret(holder *fakeHolder, legacyKey string) {
	w.t.Helper()

	w.secrets[secretKey(holder.reference.Cluster, testSecretNamespace, holder.Name)] = &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testSecretNamespace,
			Name:      holder.Name,
		},
		Data: map[string][]byte{apisv1alpha1.SecretKeyAPIExportIdentity: []byte(legacyKey)},
	}
	holder.secretRef = &corev1.SecretReference{
		Namespace: testSecretNamespace,
		Name:      holder.Name,
	}
}

// secretOf returns the identity secret of the holder, nil without one.
func (w *world) secretOf(holder *fakeHolder) *corev1.Secret {
	if holder.secretRef == nil {
		return nil
	}
	return w.secrets[secretKey(holder.reference.Cluster, holder.secretRef.Namespace, holder.secretRef.Name)]
}

// snapshot is the part of a holder that is written through the main resource, and the part written through status.
type snapshot struct {
	spec   string
	status string
}

func (w *world) snapshot(holder *fakeHolder) snapshot {
	w.t.Helper()

	spec, err := json.Marshal([]any{holder.secretRef, holder.spec, holder.Annotations, holder.Finalizers})
	require.NoError(w.t, err)
	status, err := json.Marshal([]any{holder.hash, holder.status, holder.conditions})
	require.NoError(w.t, err)
	return snapshot{
		spec:   string(spec),
		status: string(status),
	}
}

// reconcile runs one pass over the holder and reports whether the holder changed.
// It fails the test when a pass writes spec and status together, which the committer of a controller refuses.
func (w *world) reconcile(holder *fakeHolder) bool {
	w.t.Helper()

	before := w.snapshot(holder)
	result, err := w.reconciler.Reconcile(w.t.Context(), holder)
	require.NoError(w.t, err)
	after := w.snapshot(holder)

	specChanged := before.spec != after.spec
	statusChanged := before.status != after.status
	require.False(w.t, specChanged && statusChanged, "one pass changed spec and status of %s", holder.Name)
	require.Equal(w.t, specChanged, result.SpecChanged, "the result must say whether the spec of %s changed", holder.Name)
	return specChanged || statusChanged
}

// settle reconciles every holder until none changes.
// It fails the test when the holders do not come to rest.
func (w *world) settle() {
	w.t.Helper()

	const maxRounds = 30
	for range maxRounds {
		changed := false
		for _, holder := range w.holders {
			if w.reconcile(holder) {
				changed = true
			}
		}
		if !changed {
			return
		}
	}
	require.FailNow(w.t, "the holders did not come to rest")
}

// state returns the state of the identity as a shard sees it.
func (w *world) state(hash string) State {
	w.t.Helper()

	var records []Record
	for _, holder := range w.holders {
		if holder.hash == hash {
			records = append(records, Publish(holder).Record)
		}
	}
	return Merge(hash, records, w.fix.platformKeys())
}

// isMember reports whether a shard would let the holder serve its identity.
func (w *world) isMember(holder *fakeHolder) bool {
	w.t.Helper()

	return w.state(holder.hash).IsMember(holder.reference, Publish(holder).Proof)
}

func (w *world) requireValid(holder *fakeHolder) {
	w.t.Helper()

	condition := conditions.Get(holder, identityv1alpha1.IdentityValid)
	require.NotNil(w.t, condition, "%s has no IdentityValid condition", holder.Name)
	require.Equal(w.t, corev1.ConditionTrue, condition.Status, "%s: %s: %s", holder.Name, condition.Reason, condition.Message)
	require.True(w.t, w.isMember(holder), "%s reports a valid identity and is no member", holder.Name)
}

func (w *world) requireInvalid(holder *fakeHolder, reason string) {
	w.t.Helper()

	condition := conditions.Get(holder, identityv1alpha1.IdentityValid)
	require.NotNil(w.t, condition, "%s has no IdentityValid condition", holder.Name)
	require.Equal(w.t, corev1.ConditionFalse, condition.Status, "%s reports a valid identity", holder.Name)
	require.Equal(w.t, reason, condition.Reason, "%s: %s", holder.Name, condition.Message)
	require.False(w.t, w.isMember(holder), "%s reports an invalid identity and is a member", holder.Name)
}

// requireProblem requires that the intent of the holder was rejected with a message containing part.
func (w *world) requireProblem(holder *fakeHolder, part string) {
	w.t.Helper()

	condition := conditions.Get(holder, identityv1alpha1.IdentityIntentApplied)
	require.NotNil(w.t, condition, "%s reports no rejected intent", holder.Name)
	require.Equal(w.t, corev1.ConditionFalse, condition.Status)
	require.Contains(w.t, condition.Message, part)
}

func (w *world) requireNoProblem(holder *fakeHolder) {
	w.t.Helper()

	condition := conditions.Get(holder, identityv1alpha1.IdentityIntentApplied)
	if condition != nil {
		require.FailNow(w.t, "intent rejected", "%s: %s", holder.Name, condition.Message)
	}
}

func apiReferences(references ...HolderReference) []identityv1alpha1.HolderReference {
	return ReferencesToAPI(references)
}

// nativeOwner returns a settled holder that created a native identity with its master key in a secret.
func (w *world) nativeOwner() *fakeHolder {
	w.t.Helper()

	owner := w.add("cluster-a", "owner")
	w.settle()
	w.requireValid(owner)
	return owner
}

// join adds a holder that joins the identity of the owner by hash.
func (w *world) join(owner *fakeHolder, cluster, name string) *fakeHolder {
	w.t.Helper()

	joiner := w.add(cluster, name)
	joiner.spec.Hash = owner.hash
	return joiner
}

// step runs one part of a scenario whose parts build on each other.
// The titles of the parts that were reached are in the log of a failed test.
func step(t *testing.T, title string, run func()) {
	t.Helper()

	t.Log(title)
	run()
}

func TestNewReconciler(t *testing.T) {
	t.Parallel()

	valid := func() ReconcilerOptions {
		return ReconcilerOptions{
			SecretNamespace: testSecretNamespace,
			GetSecret: func(context.Context, logicalcluster.Name, string, string) (*corev1.Secret, error) {
				return nil, nil
			},
			CreateSecret:    func(context.Context, logicalcluster.Path, *corev1.Secret) error { return nil },
			UpdateSecret:    func(context.Context, logicalcluster.Path, *corev1.Secret) error { return nil },
			EnsureNamespace: func(context.Context, logicalcluster.Name) {},
			Holders:         func(string) ([]Published, error) { return nil, nil },
		}
	}

	cases := map[string]struct {
		change  func(*ReconcilerOptions)
		wantErr string
	}{
		"complete options":           {func(*ReconcilerOptions) {}, ""},
		"missing secret namespace":   {func(opts *ReconcilerOptions) { opts.SecretNamespace = "" }, "option SecretNamespace is required"},
		"missing GetSecret":          {func(opts *ReconcilerOptions) { opts.GetSecret = nil }, "option GetSecret is required"},
		"missing CreateSecret":       {func(opts *ReconcilerOptions) { opts.CreateSecret = nil }, "option CreateSecret is required"},
		"missing UpdateSecret":       {func(opts *ReconcilerOptions) { opts.UpdateSecret = nil }, "option UpdateSecret is required"},
		"missing EnsureNamespace":    {func(opts *ReconcilerOptions) { opts.EnsureNamespace = nil }, "option EnsureNamespace is required"},
		"missing Holders":            {func(opts *ReconcilerOptions) { opts.Holders = nil }, "option Holders is required"},
		"key generation is optional": {func(opts *ReconcilerOptions) { opts.GenerateKey = nil }, ""},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			opts := valid()
			cas.change(&opts)
			_, err := NewReconciler(opts)
			if cas.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, cas.wantErr)
		})
	}
}

// F3: a new holder gets a native identity whose hash is the digest of the master public key.
func TestReconciler_Reconcile_createsNativeIdentity(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	owner := w.add("cluster-a", "owner")

	require.True(t, w.reconcile(owner), "the first pass creates the secret and points the holder at it")
	require.NotNil(t, owner.secretRef)
	assert.Empty(t, owner.hash, "the hash is stored by a later pass, spec and status are not written together")

	w.settle()
	w.requireValid(owner)

	require.Len(t, w.generated, 1)
	master := PublicKey(w.generated[0])
	assert.Equal(t, NativeHash(master), owner.hash)
	assert.Equal(t, []byte(master), owner.status.Anchor)
	assert.NotNil(t, owner.status.PossessionProof)
	assert.Empty(t, owner.status.Chain)
	assert.Nil(t, owner.status.Current, "no statement is needed for a holder that has the master key")
	assert.True(t, conditions.IsTrue(owner, identityv1alpha1.IdentityAnchorVerified))

	secret := w.secretOf(owner)
	require.NotNil(t, secret)
	assert.Contains(t, secret.Data, SecretKeyMaster)
	assert.NotContains(t, secret.Data, apisv1alpha1.SecretKeyAPIExportIdentity, "a native identity has no legacy key, so it is not served with the gate off")
	assert.Equal(t, "cluster-a", secret.Annotations[logicalcluster.AnnotationKey])
}

// F3: with spec.identity.masterKey the private key never is in kcp and the controller never signs.
func TestReconciler_Reconcile_masterKeyOutside(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	fix := w.fix
	outside := fix.keys[0]

	owner := w.add("cluster-a", "owner")
	owner.spec.MasterKey = PublicKey(outside)
	w.settle()

	hash := NativeHash(PublicKey(outside))
	assert.Equal(t, hash, owner.hash)
	assert.Empty(t, w.secrets, "no secret is created for a master key kept outside")
	assert.Nil(t, owner.secretRef)
	w.requireInvalid(owner, identityv1alpha1.IdentityNotMemberReason)

	step(t, "a possession proof for another location is not stored", func() {
		proof, err := SignPossession(outside, hash, fix.intruder)
		require.NoError(t, err)
		owner.spec.PossessionProof = new(PossessionProofToAPI(proof))
		w.settle()

		assert.Nil(t, owner.status.PossessionProof)
		w.requireInvalid(owner, identityv1alpha1.IdentityNotMemberReason)
		w.requireProblem(owner, "spec.identity.possessionProof")
	})

	step(t, "a possession proof for the holder makes it a member", func() {
		proof, err := SignPossession(outside, hash, owner.reference)
		require.NoError(t, err)
		owner.spec.PossessionProof = new(PossessionProofToAPI(proof))
		w.settle()

		w.requireValid(owner)
		w.requireNoProblem(owner)
	})

	second := w.join(owner, "cluster-b", "second")

	step(t, "a member list without a statement signed outside is not in force", func() {
		owner.spec.Members = apiReferences(second.reference)
		w.settle()

		assert.Nil(t, owner.status.Current, "a controller without the master key never signs")
		w.requireInvalid(second, identityv1alpha1.IdentityNotMemberReason)
		w.requireProblem(owner, "spec.identity.members")
	})

	step(t, "a statement signed outside is stored and names the second holder", func() {
		statement := fix.statement(outside, hash, 1, second.reference)
		owner.spec.Statement = new(StatementToAPI(statement))
		w.settle()

		require.NotNil(t, owner.status.Current)
		assert.Equal(t, StatementToAPI(statement), *owner.status.Current, "the stored statement is the one signed outside")
		w.requireValid(owner)
		w.requireValid(second)
		w.requireNoProblem(owner)
		assert.Empty(t, w.secrets)
		assert.Empty(t, w.generated, "no key was generated")
	})
}

// F1: an identity that existed before keeps its hash, publishes anchor and proof, and reports the anchor as unverified.
func TestReconciler_Reconcile_legacyIdentity(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	owner := w.add("cluster-a", "owner")
	w.legacySecret(owner, "legacy-key")
	copyHolder := w.add("cluster-b", "copy")
	w.legacySecret(copyHolder, "legacy-key")

	legacyHash, err := IdentityHash(w.secretOf(owner))
	require.NoError(t, err)
	// The identity existed before the gate was turned on.
	owner.hash = legacyHash

	w.settle()

	derived, err := DeriveLegacyMasterKey([]byte("legacy-key"))
	require.NoError(t, err)

	for _, holder := range []*fakeHolder{owner, copyHolder} {
		assert.Equal(t, legacyHash, holder.hash, "the hash of a legacy identity is the one computed with the gate off")
		assert.Equal(t, []byte(PublicKey(derived)), holder.status.Anchor)
		assert.NotNil(t, holder.status.PossessionProof)
		assert.Nil(t, holder.status.Current, "no statement is written for a legacy identity by itself")
		w.requireValid(holder)

		condition := conditions.Get(holder, identityv1alpha1.IdentityAnchorVerified)
		require.NotNil(t, condition)
		assert.Equal(t, corev1.ConditionFalse, condition.Status)
		assert.Equal(t, identityv1alpha1.IdentityAnchorUnverifiedReason, condition.Reason)
	}
	assert.Empty(t, w.generated, "no key is generated for a legacy identity")
	assert.Equal(t, AnchorUnverified, w.state(legacyHash).AnchorStatus)
}

func TestReconciler_Reconcile_refusesUnusableIdentity(t *testing.T) {
	t.Parallel()

	t.Run("secret changed to another legacy key", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		owner := w.add("cluster-a", "owner")
		w.legacySecret(owner, "legacy-key")
		w.settle()
		w.requireValid(owner)
		hash := owner.hash
		stored := owner.status.DeepCopy()

		w.legacySecret(owner, "other-key")
		w.settle()

		assert.Equal(t, hash, owner.hash, "the identity hash never changes")
		assert.Equal(t, stored, owner.status, "status.identity is left alone")
		condition := conditions.Get(owner, identityv1alpha1.IdentityValid)
		require.NotNil(t, condition)
		assert.Equal(t, identityv1alpha1.IdentityVerificationFailedReason, condition.Reason)
		assert.Contains(t, condition.Message, "hash mismatch")
	})

	t.Run("secret that does not exist", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		owner := w.add("cluster-a", "owner")
		owner.secretRef = &corev1.SecretReference{
			Namespace: testSecretNamespace,
			Name:      "missing",
		}
		w.settle()

		assert.Empty(t, owner.hash)
		condition := conditions.Get(owner, identityv1alpha1.IdentityValid)
		require.NotNil(t, condition)
		assert.Equal(t, identityv1alpha1.IdentityVerificationFailedReason, condition.Reason)
	})

	t.Run("secret without any key", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		owner := w.add("cluster-a", "owner")
		w.legacySecret(owner, "legacy-key")
		w.secretOf(owner).Data = map[string][]byte{}
		w.settle()

		assert.Empty(t, owner.hash)
		condition := conditions.Get(owner, identityv1alpha1.IdentityValid)
		require.NotNil(t, condition)
		assert.Equal(t, identityv1alpha1.IdentityVerificationFailedReason, condition.Reason)
	})

	t.Run("secret with a master key that cannot be read", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		owner := w.nativeOwner()
		w.secretOf(owner).Data[SecretKeyMaster] = []byte("%%%")
		w.settle()

		condition := conditions.Get(owner, identityv1alpha1.IdentityValid)
		require.NotNil(t, condition)
		assert.Equal(t, identityv1alpha1.IdentityVerificationFailedReason, condition.Reason)
	})

	t.Run("legacy key that would hash to a native identity", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		victim := w.nativeOwner()
		attacker := w.add("cluster-x", "attacker")
		w.legacySecret(attacker, nativeAnchorPrefix+string(victim.status.Anchor))
		w.settle()

		assert.Empty(t, attacker.hash, "the public anchor of a native identity must not give its hash as a legacy key")
		w.requireValid(victim)
	})

	t.Run("hash and master key together", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		owner := w.add("cluster-a", "owner")
		owner.spec.Hash = w.fix.hash
		owner.spec.MasterKey = w.fix.anchor()
		w.settle()

		assert.Empty(t, owner.hash)
		assert.Empty(t, w.secrets)
	})

	t.Run("master key of the wrong size", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		owner := w.add("cluster-a", "owner")
		owner.spec.MasterKey = []byte("short")
		w.settle()

		assert.Empty(t, owner.hash)
	})
}

// F4, F5, S1: a holder joins by hash without a secret and serves once it is named, and stops when it is removed.
func TestReconciler_Reconcile_namedHolders(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	owner := w.nativeOwner()
	second := w.join(owner, "cluster-b", "second")
	intruder := w.join(owner, "cluster-x", "intruder")
	w.settle()

	step(t, "S1: a holder that joined by hash and is not named is no member", func() {
		w.requireInvalid(second, identityv1alpha1.IdentityNotMemberReason)
		w.requireInvalid(intruder, identityv1alpha1.IdentityNotMemberReason)
		assert.Equal(t, owner.status.Anchor, intruder.status.Anchor, "a joiner stores the verified public state")
		assert.Nil(t, intruder.status.PossessionProof)
	})

	step(t, "F4: a named holder serves and has no secret", func() {
		owner.spec.Members = apiReferences(second.reference)
		w.settle()

		w.requireValid(owner)
		w.requireValid(second)
		w.requireInvalid(intruder, identityv1alpha1.IdentityNotMemberReason)
		require.NotNil(t, owner.status.Current)
		assert.Equal(t, int64(1), owner.status.Current.Generation)
		assert.Equal(t, owner.status.Current, second.status.Current, "every holder stores the statement in force")
		assert.Nil(t, second.secretRef, "a holder that joins by hash needs no secret")
		assert.Len(t, w.secrets, 1)
	})

	step(t, "the member list of a holder without the master key is not in force", func() {
		intruder.spec.Members = apiReferences(intruder.reference)
		w.settle()

		w.requireInvalid(intruder, identityv1alpha1.IdentityNotMemberReason)
		w.requireProblem(intruder, "spec.identity.members")
		assert.Equal(t, int64(1), owner.status.Current.Generation, "nothing was signed")
	})

	step(t, "F5: a holder that is removed stops serving, the owner keeps serving", func() {
		owner.spec.Members = nil
		w.settle()

		w.requireValid(owner)
		w.requireInvalid(second, identityv1alpha1.IdentityNotMemberReason)
		require.NotNil(t, owner.status.Current)
		assert.Equal(t, int64(2), owner.status.Current.Generation)
		assert.Empty(t, owner.status.Current.Members)
	})

	step(t, "a member list with a holder named twice is not signed", func() {
		owner.spec.Members = apiReferences(second.reference, second.reference)
		w.settle()

		w.requireProblem(owner, "named twice")
		assert.Equal(t, int64(2), owner.status.Current.Generation)
	})
}

// Two holders with the master key must neither revoke each other's members without being asked
// nor replace each other's statement forever.
func TestReconciler_Reconcile_twoKeyHolders(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	first := w.add("cluster-a", "first")
	w.legacySecret(first, "legacy-key")
	second := w.add("cluster-b", "second")
	w.legacySecret(second, "legacy-key")
	w.settle()
	named := w.join(first, "cluster-c", "named")
	other := w.join(first, "cluster-d", "other")

	step(t, "a key holder without a member list does not revoke the members of another", func() {
		first.spec.Members = apiReferences(named.reference)
		w.settle()
		w.requireValid(named)

		// Any other change of the second holder leads to a new pass over it.
		second.Annotations = map[string]string{"touched": "true"}
		w.settle()

		w.requireValid(named)
		assert.Equal(t, int64(1), w.state(first.hash).Generation)
	})

	step(t, "two key holders with different member lists come to rest, the last change wins", func() {
		second.spec.Members = apiReferences(other.reference)
		w.settle()

		assert.Equal(t, int64(2), w.state(first.hash).Generation, "each list is signed once")
		w.requireValid(other)
		w.requireInvalid(named, identityv1alpha1.IdentityNotMemberReason)
		w.requireValid(first)
		w.requireValid(second)
	})

	step(t, "the first holder takes the list back by changing it", func() {
		first.spec.Members = apiReferences(named.reference, other.reference)
		w.settle()

		assert.Equal(t, int64(3), w.state(first.hash).Generation)
		w.requireValid(named)
		w.requireValid(other)
	})
}

// F9: a holder replaces the master key. The hash stays, a copy of the old secret stops being a member.
func TestReconciler_Reconcile_replacesMasterKey(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	owner := w.add("cluster-a", "owner")
	w.legacySecret(owner, "legacy-key")
	copyHolder := w.add("cluster-x", "copy")
	w.legacySecret(copyHolder, "legacy-key")
	w.settle()
	w.requireValid(owner)
	w.requireValid(copyHolder)
	hash := owner.hash

	owner.Annotations = map[string]string{identityv1alpha1.NewMasterKeyAnnotation: "true"}
	w.settle()

	require.Len(t, w.generated, 1, "one key is generated for one request")
	replacement := PublicKey(w.generated[0])

	assert.Equal(t, hash, owner.hash, "the identity hash stays while the master key is replaced")
	assert.NotContains(t, owner.Annotations, identityv1alpha1.NewMasterKeyAnnotation, "the request is taken back when it is done")
	require.Len(t, owner.status.Chain, 1)
	assert.Equal(t, []byte(replacement), owner.status.Chain[0].NextMasterKey)
	assert.Nil(t, owner.status.KeyOffer, "nothing is offered once the key is the master key")
	w.requireValid(owner)

	secret := w.secretOf(owner)
	master, err := ReadKey(secret, SecretKeyMaster)
	require.NoError(t, err)
	assert.Equal(t, replacement, PublicKey(master))
	assert.NotContains(t, secret.Data, SecretKeyNextMaster)
	assert.Contains(t, secret.Data, apisv1alpha1.SecretKeyAPIExportIdentity, "the legacy key stays, the hash computed with the gate off is unchanged")

	w.requireInvalid(copyHolder, identityv1alpha1.IdentityNotMemberReason)
	assert.Nil(t, copyHolder.status.PossessionProof, "the old key proves nothing after the transition")
	assert.Equal(t, owner.status.Chain, copyHolder.status.Chain, "every holder stores the chain")

	step(t, "a second request replaces the key again", func() {
		owner.Annotations = map[string]string{identityv1alpha1.NewMasterKeyAnnotation: "true"}
		w.settle()

		require.Len(t, w.generated, 2)
		assert.Len(t, owner.status.Chain, 2)
		assert.Equal(t, hash, owner.hash)
		w.requireValid(owner)
	})

	step(t, "a holder that is named keeps serving through a replacement", func() {
		owner.spec.Members = apiReferences(copyHolder.reference)
		w.settle()
		w.requireValid(copyHolder)

		owner.Annotations = map[string]string{identityv1alpha1.NewMasterKeyAnnotation: "true"}
		w.settle()

		assert.Len(t, owner.status.Chain, 3)
		w.requireValid(owner)
		w.requireValid(copyHolder)
	})
}

// handover is a world in which the owner of a native identity named a second holder
// and that holder generated a key of its own and offers it.
type handover struct {
	*world

	owner, successor *fakeHolder
}

func newHandover(t *testing.T) handover {
	t.Helper()

	w := newWorld(t)
	owner := w.nativeOwner()
	successor := w.join(owner, "cluster-b", "successor")
	owner.spec.Members = apiReferences(successor.reference)
	w.settle()
	w.requireValid(successor)

	successor.Annotations = map[string]string{identityv1alpha1.NewMasterKeyAnnotation: "true"}
	w.settle()
	require.NotNil(t, successor.status.KeyOffer, "a holder that asks for a key of its own offers it")
	require.NotNil(t, successor.secretRef)

	return handover{
		world:     w,
		owner:     owner,
		successor: successor,
	}
}

// name sets the successor on the owner with the offer read from the successor.
func (h handover) name() {
	h.owner.spec.Successor = &identityv1alpha1.Successor{
		Reference: ReferenceToAPI(h.successor.reference),
		KeyOffer:  *h.successor.status.KeyOffer.DeepCopy(),
	}
}

// F6: the identity is handed to another holder. The hash is equal throughout and the old holder can go.
func TestReconciler_Reconcile_handover(t *testing.T) {
	t.Parallel()

	h := newHandover(t)
	owner, successor := h.owner, h.successor
	hash := owner.hash
	offered := successor.status.KeyOffer.MasterKey

	secret := h.secretOf(successor)
	require.NotNil(t, secret)
	assert.Contains(t, secret.Data, SecretKeyNextMaster)
	assert.NotContains(t, secret.Data, SecretKeyMaster, "the key of a successor is no master key before the transition")

	h.name()
	h.settle()

	assert.Equal(t, hash, owner.hash)
	assert.Equal(t, hash, successor.hash)
	require.Len(t, owner.status.Chain, 1)
	assert.Equal(t, offered, owner.status.Chain[0].NextMasterKey)
	assert.Equal(t, owner.status.Chain, successor.status.Chain)
	assert.Equal(t, []byte(h.state(hash).MasterKey), offered)

	h.requireValid(successor)
	assert.NotNil(t, successor.status.PossessionProof, "the successor has the master key now")
	assert.Nil(t, successor.status.KeyOffer)
	assert.NotContains(t, successor.Annotations, identityv1alpha1.NewMasterKeyAnnotation)
	assert.Contains(t, h.secretOf(successor).Data, SecretKeyMaster)
	assert.NotContains(t, h.secretOf(successor).Data, SecretKeyNextMaster)

	h.requireValid(owner)
	assert.Nil(t, owner.status.PossessionProof, "the old holder is a member because it is named, not because of its key")
	assert.NotContains(t, h.secretOf(owner).Data, SecretKeyMaster, "the superseded master key is deleted once the transition is stored")
	assert.NotContains(t, owner.Finalizers, identityv1alpha1.HandoverFinalizer, "the old holder may go once the successor stores the transition")
	h.requireNoProblem(owner)

	step(t, "the successor removes the old holder", func() {
		successor.spec.Members = apiReferences(successor.reference)
		h.settle()

		h.requireValid(successor)
		h.requireInvalid(owner, identityv1alpha1.IdentityNotMemberReason)
	})

	step(t, "the identity lives on after the old holder is gone", func() {
		h.remove(owner)
		h.settle()

		h.requireValid(successor)
		assert.Equal(t, hash, successor.hash)
		assert.Len(t, successor.status.Chain, 1)
	})
}

// F7: an old holder that is deleted right after the transition is held until the successor stores it.
func TestReconciler_Reconcile_handoverFinalizer(t *testing.T) {
	t.Parallel()

	h := newHandover(t)
	owner, successor := h.owner, h.successor
	h.name()

	require.True(t, h.reconcile(owner))
	require.Contains(t, owner.Finalizers, identityv1alpha1.HandoverFinalizer, "the finalizer is set before the transition is signed")
	require.Empty(t, owner.status.Chain)

	require.True(t, h.reconcile(owner))
	require.Len(t, owner.status.Chain, 1, "the transition is signed once the finalizer is set")
	require.Empty(t, successor.status.Chain, "the successor has not seen the transition yet")

	owner.DeletionTimestamp = new(metav1.Now())
	require.False(t, h.reconcile(owner), "a deleted holder is held while only it stores the transition")
	require.Contains(t, owner.Finalizers, identityv1alpha1.HandoverFinalizer)

	require.True(t, h.reconcile(successor))
	for h.reconcile(successor) {
	}
	require.Len(t, successor.status.Chain, 1)

	require.True(t, h.reconcile(owner))
	assert.NotContains(t, owner.Finalizers, identityv1alpha1.HandoverFinalizer, "the holder is let go once the successor stores the transition")

	h.remove(owner)
	h.settle()
	h.requireValid(successor)
}

// S18 and the other ways a successor in the spec must not be followed.
func TestReconciler_Reconcile_successor(t *testing.T) {
	t.Parallel()

	// S18: the key of the successor is taken from the spec of the old holder,
	// never from the status of the successor, which someone with write access to the cache server can replace.
	t.Run("S18: a replaced offer in the status of the successor is not followed", func(t *testing.T) {
		t.Parallel()

		h := newHandover(t)
		h.name()
		offered := h.successor.status.KeyOffer.MasterKey

		generation := h.successor.status.KeyOffer.Generation
		proof, err := SignNextMaster(h.fix.attacker, h.owner.hash, generation)
		require.NoError(t, err)
		h.successor.status.KeyOffer = &identityv1alpha1.KeyOffer{
			MasterKey:  PublicKey(h.fix.attacker),
			Generation: generation,
			Proof:      proof,
		}

		require.True(t, h.reconcile(h.owner))
		require.True(t, h.reconcile(h.owner))

		require.Len(t, h.owner.status.Chain, 1)
		assert.Equal(t, offered, h.owner.status.Chain[0].NextMasterKey, "the transition names the key from the spec of the old holder")
		assert.NotEqual(t, []byte(PublicKey(h.fix.attacker)), h.owner.status.Chain[0].NextMasterKey)
	})

	t.Run("an offer whose proof was made by another key is not followed", func(t *testing.T) {
		t.Parallel()

		h := newHandover(t)
		h.name()
		h.owner.spec.Successor.MasterKey = PublicKey(h.fix.attacker)
		h.settle()

		assert.Empty(t, h.owner.status.Chain)
		h.requireProblem(h.owner, "proof is not a signature of masterKey")
		assert.NotContains(t, h.owner.Finalizers, identityv1alpha1.HandoverFinalizer)
	})

	t.Run("an offer for a generation the identity has passed is not followed", func(t *testing.T) {
		t.Parallel()

		h := newHandover(t)
		stale := h.successor.status.KeyOffer.DeepCopy()
		h.owner.spec.Members = apiReferences(h.successor.reference, h.fix.third)
		h.settle()
		require.NotEqual(t, stale.Generation, h.successor.status.KeyOffer.Generation, "the successor renews its offer when the generation moves")

		h.owner.spec.Successor = &identityv1alpha1.Successor{
			Reference: ReferenceToAPI(h.successor.reference),
			KeyOffer:  *stale,
		}
		h.settle()

		assert.Empty(t, h.owner.status.Chain, "the member change took the generation of the offer")
		h.requireProblem(h.owner, "read the offer again")

		h.name()
		h.settle()
		assert.Len(t, h.owner.status.Chain, 1, "the offer the successor made for the new generation is followed")
		h.requireValid(h.successor)
	})

	t.Run("a holder without the master key does not follow a successor in its spec", func(t *testing.T) {
		t.Parallel()

		h := newHandover(t)
		intruder := h.join(h.owner, "cluster-x", "intruder")
		intruder.Annotations = map[string]string{identityv1alpha1.NewMasterKeyAnnotation: "true"}
		h.settle()
		require.NotNil(t, intruder.status.KeyOffer)

		intruder.spec.Successor = &identityv1alpha1.Successor{
			Reference: ReferenceToAPI(intruder.reference),
			KeyOffer:  *intruder.status.KeyOffer.DeepCopy(),
		}
		h.settle()

		assert.Empty(t, h.owner.status.Chain)
		assert.Empty(t, intruder.status.Chain)
		h.requireProblem(intruder, "does not have the current master key")
		h.requireInvalid(intruder, identityv1alpha1.IdentityNotMemberReason)
		h.requireValid(h.owner)
	})

	t.Run("a successor that is the anchor again is not followed", func(t *testing.T) {
		t.Parallel()

		h := newHandover(t)
		h.name()
		h.settle()
		require.Len(t, h.successor.status.Chain, 1)

		anchor := h.generated[0]
		generation := h.state(h.owner.hash).Generation + 1
		proof, err := SignNextMaster(anchor, h.owner.hash, generation)
		require.NoError(t, err)
		h.successor.spec.Successor = &identityv1alpha1.Successor{
			Reference: ReferenceToAPI(h.owner.reference),
			KeyOffer: identityv1alpha1.KeyOffer{
				MasterKey:  PublicKey(anchor),
				Generation: generation,
				Proof:      proof,
			},
		}
		h.settle()

		assert.Len(t, h.successor.status.Chain, 1)
		h.requireProblem(h.successor, "was a master key of the identity before")
	})
}

// Whatever is signed in spec.identity is stored only when it verifies.
func TestReconciler_Reconcile_intake(t *testing.T) {
	t.Parallel()

	t.Run("S3: a statement signed with an own key is not stored", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		owner := w.nativeOwner()
		intruder := w.join(owner, "cluster-x", "intruder")
		intruder.spec.Statement = new(StatementToAPI(w.fix.statement(w.fix.attacker, owner.hash, 5, intruder.reference)))
		w.settle()

		assert.Nil(t, intruder.status.Current)
		assert.Nil(t, owner.status.Current)
		w.requireInvalid(intruder, identityv1alpha1.IdentityNotMemberReason)
		w.requireProblem(intruder, "spec.identity.statement: not signed by the current master key")
		w.requireValid(owner)
	})

	t.Run("S7: a statement of another identity is not stored", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		owner := w.nativeOwner()
		intruder := w.join(owner, "cluster-x", "intruder")
		intruder.spec.Statement = new(StatementToAPI(w.fix.statement(w.generated[0], w.fix.legacyHash, 5, intruder.reference)))
		w.settle()

		assert.Nil(t, intruder.status.Current)
		w.requireInvalid(intruder, identityv1alpha1.IdentityNotMemberReason)
		w.requireProblem(intruder, "spec.identity.statement: statement is for identity")
	})

	t.Run("S2: the public state of the owner in the spec of another holder names no other location", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		owner := w.nativeOwner()
		second := w.join(owner, "cluster-b", "second")
		owner.spec.Members = apiReferences(second.reference)
		w.settle()

		intruder := w.join(owner, "cluster-x", "intruder")
		intruder.spec.Statement = owner.status.Current.DeepCopy()
		intruder.spec.PossessionProof = owner.status.PossessionProof.DeepCopy()
		w.settle()

		w.requireInvalid(intruder, identityv1alpha1.IdentityNotMemberReason)
		assert.Nil(t, intruder.status.PossessionProof, "a proof for another location is not stored")
		w.requireProblem(intruder, "spec.identity.possessionProof")
		w.requireValid(owner)
		w.requireValid(second)
	})

	t.Run("S12: a certification signed with an own key is not stored", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		owner := w.add("cluster-a", "owner")
		w.legacySecret(owner, "legacy-key")
		w.settle()

		intruder := w.join(owner, "cluster-x", "intruder")
		intruder.spec.Certification = new(CertificationToAPI(*w.fix.certification(w.fix.attacker, owner.hash, PublicKey(w.fix.attacker))))
		w.settle()

		assert.Nil(t, intruder.status.Certification)
		assert.Nil(t, owner.status.Certification)
		assert.Equal(t, AnchorUnverified, w.state(owner.hash).AnchorStatus)
		w.requireProblem(intruder, "spec.identity.certification: not signed by a platform key")
		w.requireValid(owner)
	})

	// F15
	t.Run("a certification of a platform key clears the unverified anchor on every holder", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		owner := w.add("cluster-a", "owner")
		w.legacySecret(owner, "legacy-key")
		second := w.add("cluster-b", "second")
		w.legacySecret(second, "legacy-key")
		w.settle()
		require.True(t, conditions.IsFalse(second, identityv1alpha1.IdentityAnchorVerified))

		owner.spec.Certification = new(CertificationToAPI(*w.fix.certification(w.fix.platform, owner.hash, owner.status.Anchor)))
		w.settle()

		for _, holder := range []*fakeHolder{owner, second} {
			assert.True(t, conditions.IsTrue(holder, identityv1alpha1.IdentityAnchorVerified), holder.Name)
			assert.NotNil(t, holder.status.Certification, "every holder stores the certification")
			w.requireValid(holder)
		}
		assert.Equal(t, AnchorCertified, w.state(owner.hash).AnchorStatus)
	})

	t.Run("two certifications for one hash invalidate the identity on every holder", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		owner := w.add("cluster-a", "owner")
		w.legacySecret(owner, "legacy-key")
		second := w.add("cluster-b", "second")
		w.legacySecret(second, "legacy-key")
		w.settle()

		owner.spec.Certification = new(CertificationToAPI(*w.fix.certification(w.fix.platform, owner.hash, owner.status.Anchor)))
		second.spec.Certification = new(CertificationToAPI(*w.fix.certification(w.fix.platform, owner.hash, PublicKey(w.fix.keys[1]))))
		w.settle()

		w.requireInvalid(owner, identityv1alpha1.IdentityCertificationConflictReason)
		w.requireInvalid(second, identityv1alpha1.IdentityCertificationConflictReason)
		assert.NotEqual(t, owner.status.Certification, second.status.Certification, "each holder publishes its certification, so every shard sees both")
	})

	t.Run("S12: a recovery signed with an own key is not stored", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		owner := w.nativeOwner()
		intruder := w.join(owner, "cluster-x", "intruder")
		intruder.spec.Recovery = new(RecoveryToAPI(*w.fix.recovery(w.fix.attacker, owner.hash, 1, w.fix.attacker, intruder.reference)))
		w.settle()

		assert.Nil(t, intruder.status.Recovery)
		assert.Nil(t, owner.status.Recovery)
		w.requireInvalid(intruder, identityv1alpha1.IdentityNotMemberReason)
		w.requireProblem(intruder, "spec.identity.recovery: not signed by a platform key")
		w.requireValid(owner)
	})
}

// forked is a world with an identity whose master key, kept outside, signed two transitions.
type forked struct {
	*world

	owner, second *fakeHolder
	hash          string
}

func newForked(t *testing.T) forked {
	t.Helper()

	w := newWorld(t)
	keys := w.fix.keys
	hash := NativeHash(PublicKey(keys[0]))

	owner := w.add("cluster-a", "owner")
	owner.spec.MasterKey = PublicKey(keys[0])
	second := w.add("cluster-b", "second")
	second.spec.Hash = hash

	owner.spec.Statement = new(StatementToAPI(w.fix.transition(keys[0], keys[1], hash, 1, owner.reference, second.reference)))
	w.settle()
	w.requireValid(owner)
	w.requireValid(second)

	second.spec.Statement = new(StatementToAPI(w.fix.transition(keys[0], keys[2], hash, 1, second.reference)))
	w.settle()

	return forked{
		world:  w,
		owner:  owner,
		second: second,
		hash:   hash,
	}
}

// R2, F12: two transitions of one master key invalidate the identity everywhere. A recovery repairs it.
func TestReconciler_Reconcile_fork(t *testing.T) {
	t.Parallel()

	f := newForked(t)
	owner, second := f.owner, f.second

	for _, holder := range []*fakeHolder{owner, second} {
		f.requireInvalid(holder, identityv1alpha1.IdentityForkReason)
		assert.Len(t, holder.status.Evidence, 2, "every holder keeps both transitions as evidence")
		assert.Empty(t, holder.status.Chain)
	}

	step(t, "a statement of either branch does not repair a fork", func() {
		owner.spec.Statement = new(StatementToAPI(f.fix.statement(f.fix.keys[1], f.hash, 2, owner.reference)))
		f.settle()

		f.requireInvalid(owner, identityv1alpha1.IdentityForkReason)
		f.requireInvalid(second, identityv1alpha1.IdentityForkReason)
	})

	step(t, "a holder offers a key of its own while the identity is forked", func() {
		owner.Annotations = map[string]string{identityv1alpha1.NewMasterKeyAnnotation: "true"}
		f.settle()

		require.NotNil(t, owner.status.KeyOffer)
		f.requireInvalid(owner, identityv1alpha1.IdentityForkReason)
	})

	step(t, "F12: a recovery to the offered key makes the identity valid again", func() {
		recovery, err := SignRecovery(f.fix.platform, f.hash, 1, owner.status.KeyOffer.MasterKey, []HolderReference{second.reference})
		require.NoError(t, err)
		second.spec.Recovery = new(RecoveryToAPI(recovery))
		f.settle()

		f.requireValid(owner)
		f.requireValid(second)
		state := f.state(f.hash)
		assert.Equal(t, AnchorRecovered, state.AnchorStatus)
		assert.Empty(t, state.Evidence)
		assert.Equal(t, f.hash, owner.hash, "a recovery does not change the identity hash")
		assert.NotNil(t, owner.status.Recovery, "every holder stores the recovery")
		assert.NotNil(t, owner.status.PossessionProof, "the holder whose key the recovery names has the master key")
		assert.NotContains(t, owner.Annotations, identityv1alpha1.NewMasterKeyAnnotation)
		assert.Contains(t, f.secretOf(owner).Data, SecretKeyMaster)
	})

	step(t, "the recovered identity goes on below the new master key", func() {
		owner.spec.Members = apiReferences(owner.reference)
		f.settle()

		f.requireValid(owner)
		f.requireInvalid(second, identityv1alpha1.IdentityNotMemberReason)
		assert.Equal(t, int64(1), f.state(f.hash).Generation, "generations start again below a recovery")
	})

	step(t, "S13: an older recovery does not come back", func() {
		older, err := SignRecovery(f.fix.platform, f.hash, 1, PublicKey(f.fix.keys[3]), []HolderReference{second.reference})
		require.NoError(t, err)
		newer, err := SignRecovery(f.fix.platform, f.hash, 2, owner.status.Anchor, nil)
		require.NoError(t, err)

		owner.spec.Recovery = new(RecoveryToAPI(newer))
		f.settle()
		second.spec.Recovery = new(RecoveryToAPI(older))
		f.settle()

		state := f.state(f.hash)
		require.NotNil(t, state.Recovery)
		assert.Equal(t, int64(2), state.Recovery.Counter)
		f.requireValid(owner)
	})
}

// F8: two statements with one generation invalidate the identity. A higher generation restores it.
func TestReconciler_Reconcile_statementConflict(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	owner := w.nativeOwner()
	second := w.join(owner, "cluster-b", "second")
	third := w.join(owner, "cluster-c", "third")
	owner.spec.Members = apiReferences(second.reference)
	w.settle()
	w.requireValid(second)

	// A copy of the master key signs another statement with the same generation, as a second shard could.
	conflicting := w.fix.statement(w.generated[0], owner.hash, 1, second.reference, third.reference)
	third.spec.Statement = new(StatementToAPI(conflicting))
	w.settle()

	for _, holder := range []*fakeHolder{owner, second, third} {
		w.requireInvalid(holder, identityv1alpha1.IdentityStatementConflictReason)
		assert.Len(t, holder.status.Evidence, 2, "every holder keeps both statements as evidence")
		assert.Nil(t, holder.status.Current)
	}

	// The owner repairs it alone by changing its member list.
	owner.spec.Members = apiReferences(second.reference, owner.reference)
	w.settle()

	w.requireValid(owner)
	w.requireValid(second)
	w.requireInvalid(third, identityv1alpha1.IdentityNotMemberReason)
	state := w.state(owner.hash)
	assert.Equal(t, int64(2), state.Generation)
	assert.Empty(t, state.Evidence)
	assert.Empty(t, owner.status.Evidence)
}

// A legacy identity that was handed over lives on when every holder of the legacy key is gone.
func TestReconciler_Reconcile_legacyHandover(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	owner := w.add("cluster-a", "owner")
	w.legacySecret(owner, "legacy-key")
	w.settle()
	hash := owner.hash

	successor := w.join(owner, "cluster-b", "successor")
	owner.spec.Members = apiReferences(successor.reference)
	successor.Annotations = map[string]string{identityv1alpha1.NewMasterKeyAnnotation: "true"}
	w.settle()
	owner.spec.Successor = &identityv1alpha1.Successor{
		Reference: ReferenceToAPI(successor.reference),
		KeyOffer:  *successor.status.KeyOffer.DeepCopy(),
	}
	w.settle()
	w.requireValid(successor)
	w.requireValid(owner)
	assert.Contains(t, w.secretOf(owner).Data, apisv1alpha1.SecretKeyAPIExportIdentity, "the legacy key is never deleted by the controller")

	w.remove(owner)
	w.settle()

	w.requireValid(successor)
	assert.Equal(t, hash, successor.hash)
	assert.Equal(t, AnchorUnverified, w.state(hash).AnchorStatus)

	step(t, "a new holder with the old legacy secret is no member", func() {
		latecomer := w.add("cluster-x", "latecomer")
		w.legacySecret(latecomer, "legacy-key")
		w.settle()

		assert.Equal(t, hash, latecomer.hash)
		w.requireInvalid(latecomer, identityv1alpha1.IdentityNotMemberReason)
		w.requireValid(successor)
	})
}

func TestReconciler_Reconcile_chainFull(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	owner := w.nativeOwner()

	for range MaxChainLength {
		owner.Annotations = map[string]string{identityv1alpha1.NewMasterKeyAnnotation: "true"}
		w.settle()
	}
	require.Len(t, owner.status.Chain, MaxChainLength)
	w.requireValid(owner)

	owner.Annotations = map[string]string{identityv1alpha1.NewMasterKeyAnnotation: "true"}
	w.settle()

	assert.Len(t, owner.status.Chain, MaxChainLength, "no transition is signed beyond the limit")
	w.requireValid(owner)
	w.requireProblem(owner, "the chain of the identity is full")
}

// R7: whoever has the master key can sign the highest generation there is.
// The owner cannot sign above it; a recovery starts the identity again.
func TestReconciler_Reconcile_generationExhausted(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	owner := w.nativeOwner()
	intruder := w.join(owner, "cluster-x", "intruder")
	w.settle()
	w.requireInvalid(intruder, identityv1alpha1.IdentityNotMemberReason)

	step(t, "the intruder got hold of the master key and names itself with the highest generation", func() {
		leaked, err := ReadKey(w.secretOf(owner), SecretKeyMaster)
		require.NoError(t, err)
		intruder.spec.Statement = new(StatementToAPI(w.fix.statement(leaked, owner.hash, math.MaxInt64, intruder.reference)))
		w.settle()

		w.requireValid(intruder)
		w.requireValid(owner)
		assert.Equal(t, int64(math.MaxInt64), w.state(owner.hash).Generation)
	})

	step(t, "the owner cannot sign the intruder out", func() {
		owner.spec.Members = apiReferences(owner.reference)
		w.settle()

		w.requireProblem(owner, "the generation of the identity cannot rise any more")
		w.requireValid(intruder)
	})

	step(t, "the owner cannot move to another master key either, and offers the key for a recovery", func() {
		owner.Annotations = map[string]string{identityv1alpha1.NewMasterKeyAnnotation: "true"}
		w.settle()

		w.requireProblem(owner, "the generation of the identity cannot rise any more")
		assert.Empty(t, owner.status.Chain)
		require.NotNil(t, owner.status.KeyOffer)
		w.requireValid(intruder)
	})

	step(t, "a recovery to the offered key starts the identity again without the intruder", func() {
		recovery, err := SignRecovery(w.fix.platform, owner.hash, 1, owner.status.KeyOffer.MasterKey, nil)
		require.NoError(t, err)
		owner.spec.Recovery = new(RecoveryToAPI(recovery))
		owner.spec.Members = nil
		w.settle()

		w.requireValid(owner)
		w.requireInvalid(intruder, identityv1alpha1.IdentityNotMemberReason)
		assert.Equal(t, int64(0), w.state(owner.hash).Generation, "generations start again below a recovery")
	})
}

func TestReconciler_Reconcile_deletion(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	owner := w.nativeOwner()
	owner.DeletionTimestamp = new(metav1.Now())

	assert.False(t, w.reconcile(owner), "a deleted holder without a handover is left alone")
}

func TestReconciler_Reconcile_errors(t *testing.T) {
	t.Parallel()

	failure := apierrors.NewInternalError(assert.AnError)

	t.Run("a failed read of the secret is retried", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		owner := w.nativeOwner()
		w.reconciler.opts.GetSecret = func(context.Context, logicalcluster.Name, string, string) (*corev1.Secret, error) {
			return nil, failure
		}
		before := w.snapshot(owner)

		_, err := w.reconciler.Reconcile(t.Context(), owner)
		require.ErrorIs(t, err, failure)
		assert.Equal(t, before, w.snapshot(owner), "nothing is changed when the secret cannot be read")
	})

	t.Run("a failed listing of the holders is retried", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		owner := w.nativeOwner()
		w.reconciler.opts.Holders = func(string) ([]Published, error) {
			return nil, failure
		}
		before := w.snapshot(owner)

		_, err := w.reconciler.Reconcile(t.Context(), owner)
		require.ErrorIs(t, err, failure)
		assert.Equal(t, before, w.snapshot(owner), "nobody is judged when the holders cannot be listed")
	})

	// The informers that list holders may wait for the hashes of the core APIExports.
	t.Run("a new holder gets its hash although the holders cannot be listed yet", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.reconciler.opts.Holders = func(string) ([]Published, error) {
			return nil, ErrNotSynced
		}
		owner := w.add("cluster-a", "owner")

		require.True(t, w.reconcile(owner), "the secret is created")
		require.True(t, w.reconcile(owner), "the hash is stored")
		assert.NotEmpty(t, owner.hash)
		assert.Nil(t, owner.status, "nothing is published before the other holders are known")

		_, err := w.reconciler.Reconcile(t.Context(), owner)
		require.ErrorIs(t, err, ErrNotSynced)
	})

	t.Run("a failed write of the secret is retried and nothing is signed", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		owner := w.nativeOwner()
		owner.Annotations = map[string]string{identityv1alpha1.NewMasterKeyAnnotation: "true"}
		w.reconciler.opts.UpdateSecret = func(context.Context, logicalcluster.Path, *corev1.Secret) error {
			return failure
		}

		_, err := w.reconciler.Reconcile(t.Context(), owner)
		require.ErrorIs(t, err, failure)
		assert.Empty(t, owner.status.Chain, "no transition to a key that is not stored")
		assert.NotContains(t, w.secretOf(owner).Data, SecretKeyNextMaster)
	})

	t.Run("a failed creation of the secret is reported and retried", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t)
		w.reconciler.opts.CreateSecret = func(context.Context, logicalcluster.Path, *corev1.Secret) error {
			return failure
		}
		owner := w.add("cluster-a", "owner")

		_, err := w.reconciler.Reconcile(t.Context(), owner)
		require.ErrorIs(t, err, failure)
		assert.Nil(t, owner.secretRef)
		condition := conditions.Get(owner, identityv1alpha1.IdentityValid)
		require.NotNil(t, condition)
		assert.Equal(t, identityv1alpha1.IdentityGenerationFailedReason, condition.Reason)
	})
}
