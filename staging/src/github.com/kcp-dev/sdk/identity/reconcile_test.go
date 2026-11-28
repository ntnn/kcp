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
	"errors"
	"maps"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
)

// countingReader yields a new run of equal bytes on every read,
// so every generated key is different and the test is deterministic.
type countingReader struct {
	next byte
}

func (reader *countingReader) Read(buffer []byte) (int, error) {
	reader.next++
	for index := range buffer {
		buffer[index] = reader.next
	}
	return len(buffer), nil
}

// world is a set of holders with their secrets, one reconciler and one resolver over them.
type world struct {
	t       *testing.T
	holders []testHolder
	secrets map[string]*corev1.Secret
	// alias maps the secret of a holder to the secret of another holder it references.
	alias      map[string]string
	platform   Platform
	reconciler *Reconciler
	// failUpdate makes storing a secret fail.
	failUpdate error
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{
		t:       t,
		secrets: map[string]*corev1.Secret{},
		alias:   map[string]string{},
	}
	resolver := NewResolver(func() Platform { return w.platform })
	resolver.Register(func(hash string) ([]Holder, error) {
		var found []Holder
		for _, holder := range w.holders {
			if holder.IdentityHash() == hash {
				found = append(found, holder)
			}
		}
		return found, nil
	})

	var err error
	w.reconciler, err = NewReconciler(ReconcilerOptions{
		GetSecret: func(_ context.Context, cluster logicalcluster.Name, _, name string) (*corev1.Secret, error) {
			secret, found := w.secrets[w.secretKey(cluster.String(), name)]
			if !found {
				return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, name)
			}
			return secret, nil
		},
		UpdateSecret: func(_ context.Context, cluster logicalcluster.Path, secret *corev1.Secret) error {
			if w.failUpdate != nil {
				return w.failUpdate
			}
			w.secrets[w.secretKey(cluster.String(), secret.Name)] = secret.DeepCopy()
			return nil
		},
		Resolver: resolver,
		Random:   &countingReader{},
	})
	require.NoError(t, err)
	return w
}

// add creates a holder and its secret. A legacy key makes it a legacy holder.
func (w *world) add(name, legacyKey string) testHolder {
	holder := newTestHolder(name)
	holder.export.Spec.Identity.SecretRef = &corev1.SecretReference{
		Namespace: "kcp-system",
		Name:      name,
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kcp-system",
			Name:      name,
		},
		Data: map[string][]byte{},
	}
	if legacyKey != "" {
		secret.Data[apisv1alpha1.SecretKeyAPIExportIdentity] = []byte(legacyKey)
	}
	w.secrets[holder.Reference().Cluster+"/"+name] = secret
	w.holders = append(w.holders, holder)
	return holder
}

// secretKey returns the key of the secret a holder in cluster references by name.
func (w *world) secretKey(cluster, name string) string {
	key := cluster + "/" + name
	if target, aliased := w.alias[key]; aliased {
		return target
	}
	return key
}

// addSharing creates a holder that references the secret of another holder,
// the way two holders in one workspace share an identity.
func (w *world) addSharing(name string, other testHolder) testHolder {
	holder := w.add(name, "")
	key := holder.Reference().Cluster + "/" + name
	delete(w.secrets, key)
	w.alias[key] = other.Reference().Cluster + "/" + other.export.Name
	return holder
}

// reconcile runs one pass and stores the result the way the API server would:
// the holder gets a new resource version.
func (w *world) reconcile(holder testHolder) {
	w.t.Helper()
	require.NoError(w.t, w.reconciler.Reconcile(w.t.Context(), holder))
	version, err := strconv.Atoi(holder.export.ResourceVersion)
	require.NoError(w.t, err)
	holder.export.ResourceVersion = strconv.Itoa(version + 1)
}

// settle reconciles the holders in turn until nothing is left to do.
func (w *world) settle(holders ...testHolder) {
	w.t.Helper()
	for range 4 {
		for _, holder := range holders {
			w.reconcile(holder)
		}
	}
}

func (w *world) secret(holder testHolder) *corev1.Secret {
	return w.secrets[w.secretKey(holder.Reference().Cluster, holder.export.Name)]
}

// keyCount returns the number of private keys in the secret of holder.
func (w *world) keyCount(holder testHolder) int {
	w.t.Helper()
	keys, err := ReadKeys(w.secret(holder))
	require.NoError(w.t, err)
	return len(keys.held)
}

// state verifies the log in the status of holder.
func (w *world) state(holder testHolder) State {
	w.t.Helper()
	state, err := Verify(holder.IdentityHash(), LogFromStatus(holder.Status()), w.platform)
	require.NoError(w.t, err)
	return state
}

func (w *world) requestRotation(holder testHolder) {
	w.t.Helper()
	sequence := strconv.FormatInt(w.state(holder).Sequence, 10)
	holder.export.Annotations[identityv1alpha1.RotateAnnotation] = sequence
}

func isTrue(holder testHolder, condition conditionsv1alpha1.ConditionType) bool {
	return conditions.IsTrue(holder.export, condition)
}

func reasonOf(holder testHolder, condition conditionsv1alpha1.ConditionType) string {
	found := conditions.Get(holder.export, condition)
	if found == nil {
		return ""
	}
	return found.Reason
}

func apiRef(name string) identityv1alpha1.HolderReference {
	return ReferenceToAPI(holderRef(name))
}

func TestNewReconciler(t *testing.T) {
	t.Parallel()

	getSecret := func(context.Context, logicalcluster.Name, string, string) (*corev1.Secret, error) {
		return nil, nil
	}
	updateSecret := func(context.Context, logicalcluster.Path, *corev1.Secret) error {
		return nil
	}

	cases := map[string]ReconcilerOptions{
		"no GetSecret": {
			UpdateSecret: updateSecret,
			Resolver:     NewResolver(nil),
		},
		"no UpdateSecret": {
			GetSecret: getSecret,
			Resolver:  NewResolver(nil),
		},
		"no Resolver": {
			GetSecret:    getSecret,
			UpdateSecret: updateSecret,
		},
	}
	for title, opts := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			_, err := NewReconciler(opts)
			require.Error(t, err)
		})
	}

	_, err := NewReconciler(ReconcilerOptions{
		GetSecret:    getSecret,
		UpdateSecret: updateSecret,
		Resolver:     NewResolver(nil),
	})
	require.NoError(t, err)
}

// F1: a new holder starts a native identity.
func TestReconciler_Reconcile_native(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	a := w.add("a", "")
	a.export.Spec.Identity.Members = []identityv1alpha1.HolderReference{apiRef("b")}
	w.reconcile(a)

	log := LogFromStatus(a.Status())
	require.Len(t, log.Events, 1)
	assert.Equal(t, digestOf(t, log.Events[0]), a.IdentityHash(), "the hash is the digest of the inception event")

	state := w.state(a)
	assert.Equal(t, KindNative, state.Kind)
	assert.Equal(t, []HolderReference{holderRef("a"), holderRef("b")}, state.Members, "the holder itself is the first member")
	assert.Equal(t, identityv1alpha1.LogStatusNative, a.Status().LogStatus)
	assert.True(t, isTrue(a, apisv1alpha2.APIExportIdentityValid))
	assert.True(t, isTrue(a, identityv1alpha1.LogVerified))
	assert.True(t, isTrue(a, identityv1alpha1.LogHasCapacity))
	assert.True(t, isTrue(a, identityv1alpha1.KeyAvailable))
	assert.NotEmpty(t, state.SharedMemberKey, "a holder that references the same secret serves without being named")
	assert.Contains(t, w.secret(a).Data, SecretInception)
	assert.Contains(t, w.secret(a).Data, SecretSharedMember)

	keys, err := ReadKeys(w.secret(a))
	require.NoError(t, err)
	_, held := keys.Committed(state.NextKeyDigests)
	assert.True(t, held, "the next key is in the secret before its digest is published")
	assert.Equal(t, 2, w.keyCount(a), "the secret holds the next key and a spare key, the inception key is never stored")

	hash := a.IdentityHash()
	w.settle(a)
	assert.Equal(t, hash, a.IdentityHash())
	assert.Len(t, a.Status().Log, 1, "nothing rotates without being asked")
	assert.Equal(t, 2, w.keyCount(a), "no further key is generated")
	assert.NotEmpty(t, a.Status().SuccessorKeyDigest)
	assert.NotContains(t, state.NextKeyDigests, a.Status().SuccessorKeyDigest)

	version := a.export.ResourceVersion
	before := a.export.Status.DeepCopy()
	w.reconcile(a)
	assert.Equal(t, before, &a.export.Status, "a settled holder is not changed")
	assert.NotEqual(t, version, a.export.ResourceVersion)
}

// F15, F18: holders of one legacy secret share one log and both serve.
func TestReconciler_Reconcile_legacy(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	a := w.add("a", "legacy key")
	b := w.add("b", "legacy key")
	w.settle(a, b)

	hash, err := IdentityHash(w.secret(a))
	require.NoError(t, err)
	assert.Equal(t, hash, a.IdentityHash(), "the hash of a legacy identity is the hash of its key")
	assert.Equal(t, hash, b.IdentityHash())
	assert.Equal(t, a.Status().Log, b.Status().Log, "both holders derive one log")
	require.Len(t, a.Status().Log, 1, "a legacy identity does not rotate without being asked")

	for _, holder := range []testHolder{a, b} {
		state := w.state(holder)
		assert.Equal(t, KindUnverified, state.Kind)
		assert.Empty(t, state.Members)
		assert.True(t, isTrue(holder, apisv1alpha2.APIExportIdentityValid))
		assert.Equal(t, identityv1alpha1.LogUncertifiedReason, reasonOf(holder, identityv1alpha1.LogVerified))
		require.NotNil(t, holder.Status().SharedMemberProof)
		proof := SharedMemberProof{Signature: holder.Status().SharedMemberProof.Signature}
		require.NoError(t, VerifyShared(state, holder.Reference(), proof))
		assert.Contains(t, w.secret(holder).Data, apisv1alpha1.SecretKeyAPIExportIdentity, "the legacy key stays")
	}

	t.Run("a certification verifies the log", func(t *testing.T) {
		t.Parallel()
		certified := newWorld(t)
		holder := certified.add("a", "legacy key")
		inception, err := LegacyInception([]byte("legacy key"))
		require.NoError(t, err)
		certified.platform = newPlatform(t, certificationSeal(t, hash, inception))
		certified.settle(holder)

		assert.True(t, isTrue(holder, identityv1alpha1.LogVerified))
		assert.Equal(t, identityv1alpha1.LogStatusCertified, holder.Status().LogStatus)
	})

	t.Run("a certification of another inception event refuses the log", func(t *testing.T) {
		t.Parallel()
		certified := newWorld(t)
		holder := certified.add("a", "legacy key")
		certified.platform = newPlatform(t, certificationSeal(t, hash, newInception(t, 60, []byte{61}, nil)))
		certified.settle(holder)

		assert.Equal(t, identityv1alpha1.NotMemberReason, reasonOf(holder, apisv1alpha2.APIExportIdentityValid))
		assert.Empty(t, holder.Status().Log)
	})
}

func TestReconciler_Reconcile_refused(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		arrange func(w *world) testHolder
		reason  string
	}{
		"no secret reference": {
			arrange: func(w *world) testHolder {
				holder := w.add("a", "")
				holder.export.Spec.Identity.SecretRef = nil
				return holder
			},
			reason: apisv1alpha2.IdentityVerificationFailedReason,
		},
		"missing secret": {
			arrange: func(w *world) testHolder {
				holder := w.add("a", "")
				delete(w.secrets, "cluster-a/a")
				return holder
			},
			reason: apisv1alpha2.IdentityVerificationFailedReason,
		},
		"malformed key in the secret": {
			arrange: func(w *world) testHolder {
				holder := w.add("a", "")
				w.secret(holder).Data[SecretKeyPrefix+legacyHash] = []byte("not a key")
				return holder
			},
			reason: apisv1alpha2.IdentityVerificationFailedReason,
		},
		"legacy key changed after the hash was set": {
			arrange: func(w *world) testHolder {
				holder := w.add("a", "legacy key")
				w.settle(holder)
				w.secret(holder).Data[apisv1alpha1.SecretKeyAPIExportIdentity] = []byte("other key")
				return holder
			},
			reason: apisv1alpha2.IdentityVerificationFailedReason,
		},
		"hash to join changed after the hash was set": {
			arrange: func(w *world) testHolder {
				holder := w.add("a", "")
				w.settle(holder)
				holder.export.Spec.Identity.Hash = legacyHash
				return holder
			},
			reason: apisv1alpha2.IdentityVerificationFailedReason,
		},
		// S1
		"joining an identity without being named": {
			arrange: func(w *world) testHolder {
				victim := w.add("a", "")
				w.settle(victim)
				holder := w.add("attacker", "")
				holder.export.Spec.Identity.Hash = victim.IdentityHash()
				return holder
			},
			reason: identityv1alpha1.NotMemberReason,
		},
		// A joining holder that later drops spec.identity.hash must not keep a claim on the hash.
		"joining an unlogged identity, then removing the hash to join": {
			arrange: func(w *world) testHolder {
				victim := w.add("a", "")
				victim.export.Status.IdentityHash = legacyHash
				holder := w.add("attacker", "")
				holder.export.Spec.Identity.Hash = legacyHash
				w.settle(holder)
				require.Empty(w.t, holder.IdentityHash())
				holder.export.Spec.Identity.Hash = ""
				return holder
			},
			reason: "",
		},
		"joining an identity no holder has a log for": {
			arrange: func(w *world) testHolder {
				holder := w.add("attacker", "")
				holder.export.Spec.Identity.Hash = legacyHash
				return holder
			},
			reason: identityv1alpha1.NotMemberReason,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			w := newWorld(t)
			holder := cas.arrange(w)
			before := holder.IdentityHash()
			w.settle(holder)

			assert.Equal(t, cas.reason, reasonOf(holder, apisv1alpha2.APIExportIdentityValid))
			assert.NotEqual(t, legacyHash, holder.IdentityHash(), "the holder never claims the hash it tried to join")
			if before != "" {
				assert.Equal(t, before, holder.IdentityHash(), "the hash never changes")
			}
		})
	}
}

// F6, F7: a holder joins by hash, serves once it is named and stops once it is removed.
func TestReconciler_Reconcile_members(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	a := w.add("a", "")
	w.settle(a)
	hash := a.IdentityHash()

	b := w.add("b", "")
	b.export.Spec.Identity.Hash = hash
	w.settle(a, b)
	require.Empty(t, b.IdentityHash(), "a joining holder does not claim the hash before the log names it")
	require.Empty(t, b.Status().Log)
	require.Equal(t, identityv1alpha1.NotMemberReason, reasonOf(b, apisv1alpha2.APIExportIdentityValid))
	require.NotEmpty(t, b.Status().SuccessorKeyDigest, "a joining holder publishes a key to receive authority with")
	require.Len(t, a.Status().Log, 1)

	a.export.Spec.Identity.Members = []identityv1alpha1.HolderReference{apiRef("b")}
	w.settle(a, b)

	require.Equal(t, hash, b.IdentityHash(), "a named holder claims the hash")
	state := w.state(b)
	assert.Equal(t, hash, a.IdentityHash(), "the hash stays fixed while the key rotates")
	assert.Equal(t, int64(1), state.Sequence, "a change of the members rotates once")
	assert.Equal(t, []HolderReference{holderRef("a"), holderRef("b")}, state.Members)
	assert.Equal(t, a.Status().Log, b.Status().Log, "every holder stores the merged log")
	assert.True(t, isTrue(a, apisv1alpha2.APIExportIdentityValid))
	assert.True(t, isTrue(b, apisv1alpha2.APIExportIdentityValid))

	b.export.Spec.Identity.Members = []identityv1alpha1.HolderReference{apiRef("attacker")}
	w.settle(a, b)
	assert.Len(t, b.Status().Log, 2, "the members of a holder without authority do not count")

	a.export.Spec.Identity.Members = nil
	w.settle(a, b)
	assert.Equal(t, int64(2), w.state(a).Sequence)
	assert.True(t, isTrue(a, apisv1alpha2.APIExportIdentityValid))
	assert.Equal(t, identityv1alpha1.NotMemberReason, reasonOf(b, apisv1alpha2.APIExportIdentityValid))
}

// F3: a requested rotation keeps the hash, rotates once and deletes the used key.
func TestReconciler_Reconcile_rotate(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	a := w.add("a", "")
	w.settle(a)
	hash := a.IdentityHash()
	used := w.state(a).NextKeyDigests[0]

	w.requestRotation(a)
	w.settle(a)

	state := w.state(a)
	assert.Equal(t, hash, a.IdentityHash())
	assert.Equal(t, int64(1), state.Sequence, "one request rotates once")
	assert.NotContains(t, state.NextKeyDigests, used)
	assert.NotContains(t, w.secret(a).Data, SecretKeyPrefix+used, "the key that signed the event is deleted")
	assert.Equal(t, 2, w.keyCount(a))
	assert.True(t, isTrue(a, apisv1alpha2.APIExportIdentityValid))

	// A holder without authority cannot rotate.
	{
		b := w.add("b", "")
		b.export.Spec.Identity.Hash = hash
		w.settle(b)
		b.export.Annotations[identityv1alpha1.RotateAnnotation] = "1"
		w.settle(b)

		assert.Len(t, a.Status().Log, 2)
		assert.Empty(t, b.Status().Log)
		assert.Equal(t, identityv1alpha1.KeyMissingReason, reasonOf(b, identityv1alpha1.KeyAvailable))
	}
}

// F22: a next key the owner moved out is not generated again.
func TestReconciler_Reconcile_keyMovedOut(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	a := w.add("a", "")
	w.settle(a)
	next := SecretKeyPrefix + w.state(a).NextKeyDigests[0]
	moved := w.secret(a).Data[next]
	delete(w.secret(a).Data, next)

	w.requestRotation(a)
	w.settle(a)
	assert.Len(t, a.Status().Log, 1, "no rotation while the key is missing")
	assert.Equal(t, 1, w.keyCount(a), "no key is generated in its place")
	assert.Equal(t, identityv1alpha1.KeyMissingReason, reasonOf(a, identityv1alpha1.KeyAvailable))
	assert.True(t, isTrue(a, apisv1alpha2.APIExportIdentityValid), "the holder keeps serving")

	w.secret(a).Data[next] = moved
	w.settle(a)
	assert.Len(t, a.Status().Log, 2, "the rotation succeeds once the key is back")
	assert.True(t, isTrue(a, identityv1alpha1.KeyAvailable))

	// A spare key the owner moved out is not generated again.
	{
		spare := SecretKeyPrefix + a.Status().SuccessorKeyDigest
		require.Contains(t, w.secret(a).Data, spare)
		delete(w.secret(a).Data, spare)
		published := a.Status().SuccessorKeyDigest

		w.requestRotation(a)
		w.settle(a)
		assert.Len(t, a.Status().Log, 2)
		assert.Equal(t, 1, w.keyCount(a))
		assert.Equal(t, published, a.Status().SuccessorKeyDigest, "the published digest stays")
		assert.Equal(t, identityv1alpha1.KeyMissingReason, reasonOf(a, identityv1alpha1.KeyAvailable))
	}
}

// S26: a recovery gives the identity back for good only when it commits to a key
// generated after the secret leaked.
func TestReconciler_Reconcile_replaceSuccessorKey(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		replace bool
		// sequence is the position of the last event after the thief asked to rotate.
		sequence int64
	}{
		"the recovery commits to a key the thief has a copy of: the thief rotates": {
			sequence: 2,
		},
		"the owner replaces the key first: the thief has nothing to rotate with": {
			replace:  true,
			sequence: 1,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			w := newWorld(t)
			a := w.add("a", "")
			w.settle(a)
			hash := a.IdentityHash()
			inception := LogFromStatus(a.Status()).Events[0]

			// The secret leaks: the thief has every key in it, the spare key included.
			thief := w.add("thief", "")
			w.secret(thief).Data = maps.Clone(w.secret(a).Data)
			w.settle(a, thief)
			require.True(t, isTrue(thief, apisv1alpha2.APIExportIdentityValid), "a copy of the secret makes a member")

			leaked := a.Status().SuccessorKeyDigest
			if cas.replace {
				a.export.Annotations[identityv1alpha1.ReplaceSuccessorKeyAnnotation] = leaked
				w.settle(a)
				require.NotEqual(t, leaked, a.Status().SuccessorKeyDigest)
				require.NotContains(t, w.secret(a).Data, SecretKeyPrefix+leaked, "the discarded key is deleted")
				require.Contains(t, w.secret(a).Data, SecretKeyPrefix+a.Status().SuccessorKeyDigest)

				replaced := a.Status().SuccessorKeyDigest
				w.settle(a)
				require.Equal(t, replaced, a.Status().SuccessorKeyDigest, "one request replaces once")
			}

			recovery := newRecovery(t, inception, nil, func(body *Recovery) {
				body.NextKeyDigests = []string{a.Status().SuccessorKeyDigest}
				body.Members = []HolderReference{holderRef("a")}
			})
			w.platform = newPlatform(t, recoverySeal(t, hash, recovery))
			a.export.Spec.Identity.Recovery = EventsToAPI([]Event{recovery})
			w.settle(a, thief)
			require.Equal(t, int64(1), w.state(a).Sequence)
			require.Equal(t, identityv1alpha1.NotMemberReason, reasonOf(thief, apisv1alpha2.APIExportIdentityValid),
				"a recovery event carries no shared member key")

			thief.export.Annotations[identityv1alpha1.RotateAnnotation] = "1"
			w.settle(thief, a)
			assert.Equal(t, cas.sequence, w.state(a).Sequence)
			assert.Equal(t, cas.replace, isTrue(a, apisv1alpha2.APIExportIdentityValid))
		})
	}

	// A key an event committed to is the next key: a request cannot discard it.
	w := newWorld(t)
	a := w.add("a", "")
	w.settle(a)
	committed := w.state(a).NextKeyDigests[0]
	a.export.Annotations[identityv1alpha1.ReplaceSuccessorKeyAnnotation] = committed
	w.settle(a)
	assert.Contains(t, w.secret(a).Data, SecretKeyPrefix+committed)
	assert.Equal(t, 2, w.keyCount(a))
}

// F23, S3: revoking the shared secret removes holders that only have a copy of it.
func TestReconciler_Reconcile_revokeSharedSecret(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	a := w.add("a", "legacy key")
	b := w.add("b", "legacy key")
	w.settle(a, b)
	hash := a.IdentityHash()
	require.True(t, isTrue(b, apisv1alpha2.APIExportIdentityValid))

	a.export.Spec.Identity.RevokeSharedSecret = true
	w.settle(a, b)

	state := w.state(a)
	assert.Equal(t, hash, a.IdentityHash())
	assert.Equal(t, int64(1), state.Sequence)
	assert.Empty(t, state.SharedMemberKey)
	assert.Equal(t, []HolderReference{holderRef("a")}, state.Members, "the revoking holder names itself")
	assert.True(t, isTrue(a, apisv1alpha2.APIExportIdentityValid))
	assert.Nil(t, a.Status().SharedMemberProof)

	assert.Equal(t, identityv1alpha1.NotMemberReason, reasonOf(b, apisv1alpha2.APIExportIdentityValid))
	assert.Nil(t, b.Status().SharedMemberProof)
	assert.Len(t, b.Status().Log, 2, "the copy of the secret has no authority after the rotation")

	c := w.add("c", "legacy key")
	w.settle(c)
	assert.Equal(t, identityv1alpha1.NotMemberReason, reasonOf(c, apisv1alpha2.APIExportIdentityValid),
		"a new holder with the leaked secret is no member")
}

// F9, F19, S22: authority moves to the successor by one rotation.
func TestReconciler_Reconcile_handover(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	a := w.add("a", "")
	w.settle(a)
	hash := a.IdentityHash()
	b := w.add("b", "")
	b.export.Spec.Identity.Hash = hash
	b.export.Spec.Identity.Members = []identityv1alpha1.HolderReference{apiRef("a")}
	a.export.Spec.Identity.Members = []identityv1alpha1.HolderReference{apiRef("b")}
	w.settle(a, b)
	require.Equal(t, int64(1), w.state(a).Sequence)

	successorKey := b.Status().SuccessorKeyDigest
	a.export.Spec.Identity.Successor = &identityv1alpha1.Successor{
		Holder:    apiRef("b"),
		KeyDigest: successorKey,
	}
	// A tampered replica of the successor publishes another key
	// while the old holder writes the handover event.
	b.export.Status.Identity.SuccessorKeyDigest = keyDigests(66)[0]

	w.reconcile(a)
	assert.Contains(t, a.export.Finalizers, identityv1alpha1.HandoverFinalizer, "the finalizer is set before the event is written")
	assert.Len(t, a.Status().Log, 2)

	w.reconcile(a)
	handover := w.state(a)
	require.Equal(t, int64(2), handover.Sequence)
	assert.Contains(t, handover.NextKeyDigests, successorKey, "the event commits to the digest of the spec")
	assert.NotContains(t, handover.NextKeyDigests, keyDigests(66)[0])
	assert.Len(t, handover.NextKeyDigests, 2, "the old holder keeps a reserve key")
	assert.Equal(t, []HolderReference{holderRef("b"), holderRef("a")}, handover.Members,
		"the successor is the first member: it acts on its spec next")
	b.export.Status.Identity.SuccessorKeyDigest = successorKey

	// Deletion of the old holder is held until the successor stores the event.
	{
		now := metav1.Now()
		a.export.DeletionTimestamp = &now
		w.reconcile(a)
		assert.Contains(t, a.export.Finalizers, identityv1alpha1.HandoverFinalizer)
		a.export.DeletionTimestamp = nil
	}

	w.settle(b, a)
	state := w.state(b)
	assert.Equal(t, hash, b.IdentityHash())
	assert.Equal(t, int64(3), state.Sequence, "the successor rotates when it takes over")
	assert.Equal(t, []HolderReference{holderRef("b"), holderRef("a")}, state.Members)
	assert.Len(t, state.NextKeyDigests, 1, "the successor drops the reserve key of the old holder")
	assert.True(t, isTrue(a, apisv1alpha2.APIExportIdentityValid), "the old holder serves until an event removes it")
	assert.True(t, isTrue(b, apisv1alpha2.APIExportIdentityValid))
	assert.NotContains(t, a.export.Finalizers, identityv1alpha1.HandoverFinalizer)

	keys, err := ReadKeys(w.secret(a))
	require.NoError(t, err)
	for _, digest := range handover.NextKeyDigests {
		_, held := keys.Private(digest)
		assert.False(t, held, "the old holder deletes its reserve key once the successor rotated")
	}

	// The old holder has no authority left.
	w.requestRotation(a)
	w.settle(a, b)
	assert.Equal(t, int64(3), w.state(a).Sequence)
	assert.Equal(t, identityv1alpha1.KeyMissingReason, reasonOf(a, identityv1alpha1.KeyAvailable))
}

// F10: without the successor the old holder keeps authority through its reserve key.
func TestReconciler_Reconcile_handoverAbandoned(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	a := w.add("a", "")
	w.settle(a)
	b := w.add("b", "")
	b.export.Spec.Identity.Hash = a.IdentityHash()
	a.export.Spec.Identity.Members = []identityv1alpha1.HolderReference{apiRef("b")}
	w.settle(a, b)
	a.export.Spec.Identity.Successor = &identityv1alpha1.Successor{
		Holder:    apiRef("b"),
		KeyDigest: b.Status().SuccessorKeyDigest,
	}
	w.settle(a)
	require.Equal(t, int64(2), w.state(a).Sequence)
	require.Contains(t, a.export.Finalizers, identityv1alpha1.HandoverFinalizer)

	// The successor is deleted before it rotates. The old holder is not the first
	// member any more, so its owner has to ask for the rotation.
	w.holders = w.holders[:1]
	a.export.Spec.Identity.Successor = nil
	a.export.Spec.Identity.Members = nil
	w.settle(a)
	require.Equal(t, int64(2), w.state(a).Sequence, "the old holder does not take authority back on its own")
	w.requestRotation(a)
	w.settle(a)

	state := w.state(a)
	assert.Equal(t, int64(3), state.Sequence, "the old holder rotates with its reserve key")
	assert.Equal(t, []HolderReference{holderRef("a")}, state.Members)
	assert.Len(t, state.NextKeyDigests, 1)
	assert.NotContains(t, a.export.Finalizers, identityv1alpha1.HandoverFinalizer)
	assert.True(t, isTrue(a, apisv1alpha2.APIExportIdentityValid))

	w.requestRotation(a)
	w.settle(a)
	assert.Equal(t, int64(4), w.state(a).Sequence, "the old holder keeps authority")
}

func TestReconciler_Reconcile_handoverNeedsMember(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	a := w.add("a", "")
	w.settle(a)
	a.export.Spec.Identity.Successor = &identityv1alpha1.Successor{
		Holder:    apiRef("b"),
		KeyDigest: keyDigests(66)[0],
	}
	w.settle(a)

	assert.Len(t, a.Status().Log, 1, "authority is not handed to a holder that is no member")
	assert.NotContains(t, a.export.Finalizers, identityv1alpha1.HandoverFinalizer)
}

// F11, F14, S8, S13: a fork invalidates the identity, a sealed recovery restores it.
func TestReconciler_Reconcile_recovery(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	a := w.add("a", "")
	w.settle(a)
	hash := a.IdentityHash()
	inception := LogFromStatus(a.Status()).Events[0]

	// The test keeps a copy of the next key and signs a competing event with it.
	keys, err := ReadKeys(w.secret(a))
	require.NoError(t, err)
	stolen, held := keys.Committed(w.state(a).NextKeyDigests)
	require.True(t, held)
	competing, err := Sign(Event{Rotate: &Rotate{
		Version:        FormatVersion,
		Algorithm:      AlgorithmEd25519SHA256,
		Sequence:       1,
		Previous:       digestOf(t, inception),
		PublicKey:      publicOf(stolen),
		NextKeyDigests: keyDigests(66),
		Members:        []HolderReference{holderRef("attacker")},
	}}, stolen)
	require.NoError(t, err)

	w.requestRotation(a)
	w.settle(a)
	require.Equal(t, int64(1), w.state(a).Sequence)

	attacker := w.add("attacker", "")
	attacker.export.Spec.Identity.Hash = hash
	attacker.claiming(hash, Log{Events: []Event{inception, competing}})
	w.settle(a, attacker)

	assert.Equal(t, identityv1alpha1.ForkedReason, reasonOf(a, apisv1alpha2.APIExportIdentityValid))
	assert.Equal(t, identityv1alpha1.ForkedReason, reasonOf(attacker, apisv1alpha2.APIExportIdentityValid),
		"the attacker is not served either")
	assert.Len(t, a.Status().Log, 1, "the log ends before the fork")
	assert.Len(t, a.Status().Fork, 2, "the evidence is kept")

	w.requestRotation(a)
	w.settle(a)
	assert.Len(t, a.Status().Log, 1, "a forked log takes no rotation")

	recovery := newRecovery(t, inception, nil, func(body *Recovery) {
		body.NextKeyDigests = []string{a.Status().SuccessorKeyDigest}
		body.Members = []HolderReference{holderRef("a")}
	})

	// A recovery without a seal is not taken in.
	a.export.Spec.Identity.Recovery = EventsToAPI([]Event{recovery})
	w.settle(a, attacker)
	assert.Equal(t, identityv1alpha1.ForkedReason, reasonOf(a, apisv1alpha2.APIExportIdentityValid))
	assert.Len(t, a.Status().Log, 1)

	// A sealed recovery restores the identity.
	{
		w.platform = newPlatform(t, recoverySeal(t, hash, recovery))
		a.export.Spec.Identity.Recovery = EventsToAPI([]Event{recovery})
		w.settle(a, attacker)

		state := w.state(a)
		assert.True(t, isTrue(a, apisv1alpha2.APIExportIdentityValid))
		assert.Equal(t, hash, a.IdentityHash())
		assert.Equal(t, int64(1), state.Sequence)
		assert.Equal(t, int64(1), state.RecoverySeal)
		assert.Empty(t, a.Status().Fork)
		assert.Equal(t, identityv1alpha1.NotMemberReason, reasonOf(attacker, apisv1alpha2.APIExportIdentityValid))
		assert.Equal(t, a.Status().Log, attacker.Status().Log, "every holder stores the recovered log")

		w.requestRotation(a)
		w.settle(a)
		assert.Equal(t, int64(2), w.state(a).Sequence, "the recovered holder has authority again")
	}
}

// Only a sealed recovery and the chain below it enter a log through a spec.
func TestReconciler_Reconcile_intake(t *testing.T) {
	t.Parallel()

	t.Run("an inception event in a spec starts no log for a legacy identity", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		attacker := w.add("attacker", "")
		attacker.export.Spec.Identity.Hash = legacyHash
		attacker.export.Spec.Identity.Recovery = EventsToAPI([]Event{
			newInception(t, 60, []byte{61}, func(body *Inception) {
				body.Members = []HolderReference{holderRef("attacker")}
			}),
		})
		w.settle(attacker)

		assert.Empty(t, attacker.Status().Log)
		assert.Equal(t, identityv1alpha1.NotMemberReason, reasonOf(attacker, apisv1alpha2.APIExportIdentityValid))
	})

	t.Run("an inception event in a spec does not fork a legacy identity", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		victim := w.add("a", "legacy key")
		w.settle(victim)
		attacker := w.add("attacker", "")
		attacker.export.Spec.Identity.Hash = victim.IdentityHash()
		attacker.export.Spec.Identity.Recovery = EventsToAPI([]Event{newInception(t, 60, []byte{61}, nil)})
		w.settle(attacker, victim)

		assert.True(t, isTrue(victim, apisv1alpha2.APIExportIdentityValid))
		assert.Empty(t, victim.Status().Fork)
		assert.Empty(t, attacker.Status().Fork)
	})

	t.Run("the chain below a sealed recovery is taken in", func(t *testing.T) {
		t.Parallel()
		chain := newChain(t, 2)
		recovery := newRecovery(t, chain[2], []byte{9}, func(body *Recovery) {
			body.Members = []HolderReference{holderRef("b")}
		})
		hash := digestOf(t, chain[0])
		unrelated := newInception(t, 60, []byte{61}, nil)

		w := newWorld(t)
		w.platform = newPlatform(t, recoverySeal(t, hash, recovery))
		b := w.add("b", "")
		b.export.Spec.Identity.Hash = hash
		b.export.Spec.Identity.Recovery = EventsToAPI([]Event{recovery, chain[1], unrelated, chain[2], chain[0]})
		w.settle(b)

		assert.Equal(t, EventsToAPI(append(chain, recovery)), b.Status().Log)
		assert.True(t, isTrue(b, apisv1alpha2.APIExportIdentityValid), "the last holder gone, a recovery brings the identity back")
	})

	t.Run("sealedIntake takes nothing without a sealed recovery", func(t *testing.T) {
		t.Parallel()
		chain := newChain(t, 2)
		recovery := newRecovery(t, chain[2], []byte{9}, nil)
		hash := digestOf(t, chain[0])

		assert.Empty(t, sealedIntake(hash, Platform{}, append(chain, recovery)))
		assert.Empty(t, sealedIntake(hash, newPlatform(t, recoverySeal(t, hash, recovery)), chain),
			"a seal without its recovery event takes nothing")
		assert.Empty(t, sealedIntake(hash, newPlatform(t, recoverySeal(t, legacyHash, recovery)), append(chain, recovery)),
			"a seal for another identity takes nothing")
		assert.Len(t, sealedIntake(hash, newPlatform(t, recoverySeal(t, hash, recovery)), []Event{recovery, chain[2], chain[0], {}}), 2,
			"the chain is taken down to the first gap")
	})
}

func TestReconciler_Reconcile_fullLog(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	a := w.add("a", "")
	w.settle(a)
	for range MaxEvents - 1 {
		w.requestRotation(a)
		w.reconcile(a)
		w.reconcile(a)
	}
	require.Len(t, a.Status().Log, MaxEvents)
	assert.Equal(t, identityv1alpha1.LogFullReason, reasonOf(a, identityv1alpha1.LogHasCapacity))
	assert.True(t, isTrue(a, apisv1alpha2.APIExportIdentityValid), "a full log is still served")

	w.requestRotation(a)
	w.settle(a)
	assert.Len(t, a.Status().Log, MaxEvents, "a full log takes no rotation")
}

func TestReconciler_Reconcile_deleting(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	a := w.add("a", "")
	now := metav1.Now()
	a.export.DeletionTimestamp = &now
	w.settle(a)

	assert.Empty(t, a.IdentityHash(), "a holder that is being deleted starts no identity")
	assert.Nil(t, a.Status())

	// A holder may lose its secret before it is gone itself, for example when its
	// workspace is deleted. The finalizer must not wait for the secret.
	b := w.add("b", "")
	w.settle(b)
	b.export.Finalizers = []string{identityv1alpha1.HandoverFinalizer, "example.com/other"}
	delete(w.secrets, "cluster-b/b")
	b.export.DeletionTimestamp = &now
	before := b.export.Status.DeepCopy()
	w.settle(b)

	assert.Equal(t, []string{"example.com/other"}, b.export.Finalizers,
		"the handover finalizer of a holder without a pending handover is released without its secret")
	assert.Equal(t, before, &b.export.Status, "the status of a holder that is being deleted is left alone")
}

// A key is stored before its digest is published. When storing fails nothing is published.
func TestReconciler_Reconcile_secretUpdateFails(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	a := w.add("a", "")
	w.failUpdate = errors.New("conflict")

	err := w.reconciler.Reconcile(t.Context(), a)
	require.ErrorIs(t, err, w.failUpdate)
	assert.Empty(t, a.IdentityHash())
	assert.Nil(t, a.Status())
	assert.Equal(t, 0, w.keyCount(a))
}

// Holders that reference one secret share one identity, as they do without logs.
func TestReconciler_Reconcile_sharedSecret(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	a := w.add("a", "")
	w.settle(a)
	hash := a.IdentityHash()

	b := w.addSharing("b", a)
	b.export.Spec.Identity.Members = []identityv1alpha1.HolderReference{apiRef("attacker")}
	w.settle(a, b)

	require.Equal(t, hash, b.IdentityHash(), "the second holder starts the log of the secret, not one of its own")
	assert.True(t, isTrue(b, apisv1alpha2.APIExportIdentityValid))
	assert.NotNil(t, b.Status().SharedMemberProof, "it serves by the shared member key, the log does not name it")
	assert.Equal(t, []HolderReference{holderRef("a")}, w.state(b).Members)
	assert.Len(t, a.Status().Log, 1,
		"only the first member acts on its spec: holders with the same keys do not rewrite each other's members")
	assert.Equal(t, a.Status().Log, b.Status().Log)

	// The owner asks the second holder to rotate. It has the keys, so it can.
	w.requestRotation(b)
	w.settle(a, b)
	state := w.state(a)
	assert.Equal(t, int64(1), state.Sequence)
	assert.Equal(t, []HolderReference{holderRef("b"), holderRef("attacker")}, state.Members)
	assert.True(t, isTrue(a, apisv1alpha2.APIExportIdentityValid), "the first holder keeps serving by the shared member key")
	assert.Len(t, a.Status().Log, 2, "the holder that is no longer first does not rotate back")

	// Revoking the shared secret leaves the named members only.
	b.export.Spec.Identity.Members = nil
	b.export.Spec.Identity.RevokeSharedSecret = true
	w.settle(a, b)
	assert.Empty(t, w.state(b).SharedMemberKey)
	assert.True(t, isTrue(b, apisv1alpha2.APIExportIdentityValid))
	assert.Equal(t, identityv1alpha1.NotMemberReason, reasonOf(a, apisv1alpha2.APIExportIdentityValid))
	assert.Equal(t, hash, a.IdentityHash())
}

// S2: the inception event is public. Putting it into a secret without the keys gives no claim.
func TestReconciler_Reconcile_copiedInception(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	victim := w.add("a", "")
	w.settle(victim)

	attacker := w.add("attacker", "")
	require.NoError(t, SetInception(w.secret(attacker), LogFromStatus(victim.Status()).Events[0]))
	w.settle(attacker, victim)

	assert.Empty(t, attacker.IdentityHash(), "the hash is not written to the status of a holder that is no member")
	assert.Empty(t, attacker.Status().Log)
	assert.Nil(t, attacker.Status().SharedMemberProof)
	assert.Equal(t, identityv1alpha1.NotMemberReason, reasonOf(attacker, apisv1alpha2.APIExportIdentityValid))
	assert.True(t, isTrue(victim, apisv1alpha2.APIExportIdentityValid))

	attacker.export.Annotations[identityv1alpha1.RotateAnnotation] = "0"
	w.settle(attacker, victim)
	assert.Len(t, victim.Status().Log, 1, "without the next key nothing is rotated")
}

// The inception event is in the secret before the status: a pass that fails
// to store the status starts the same identity again, not another one.
func TestReconciler_Reconcile_inceptionRepeats(t *testing.T) {
	t.Parallel()

	w := newWorld(t)
	a := w.add("a", "")
	w.reconcile(a)
	hash := a.IdentityHash()
	require.NotEmpty(t, hash)

	// The status write is lost.
	a.export.Status = apisv1alpha2.APIExportStatus{}
	w.settle(a)
	assert.Equal(t, hash, a.IdentityHash())
	assert.Len(t, a.Status().Log, 1)
}
