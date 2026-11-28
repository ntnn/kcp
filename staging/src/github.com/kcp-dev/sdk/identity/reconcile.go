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
	"errors"
	"fmt"
	"slices"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/klog/v2"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
)

// ReconcilerOptions configures the Reconciler.
// Expects functions rather than clients to write tests without mocking.
type ReconcilerOptions struct {
	// SecretNamespace is the namespace a generated identity secret is created in.
	SecretNamespace string

	GetSecret    func(ctx context.Context, cluster logicalcluster.Name, namespace, name string) (*corev1.Secret, error)
	CreateSecret func(ctx context.Context, cluster logicalcluster.Path, secret *corev1.Secret) error
	UpdateSecret func(ctx context.Context, cluster logicalcluster.Path, secret *corev1.Secret) error
	// EnsureNamespace creates SecretNamespace in the cluster when it is missing.
	EnsureNamespace func(ctx context.Context, cluster logicalcluster.Name)

	// Holders returns what every holder of an identity publishes, on this shard and on the others.
	Holders func(identityHash string) ([]Published, error)
	// PlatformKeys are the keys that may certify and recover identities.
	PlatformKeys []ed25519.PublicKey

	// GenerateKey is a seam for tests. Defaults to GenerateMasterKey.
	GenerateKey func() (ed25519.PrivateKey, error)
}

func (opts *ReconcilerOptions) validate() error {
	if opts.SecretNamespace == "" {
		return errors.New("option SecretNamespace is required")
	}
	if opts.GetSecret == nil {
		return errors.New("option GetSecret is required")
	}
	if opts.CreateSecret == nil {
		return errors.New("option CreateSecret is required")
	}
	if opts.UpdateSecret == nil {
		return errors.New("option UpdateSecret is required")
	}
	if opts.EnsureNamespace == nil {
		return errors.New("option EnsureNamespace is required")
	}
	if opts.Holders == nil {
		return errors.New("option Holders is required")
	}
	if opts.GenerateKey == nil {
		opts.GenerateKey = GenerateMasterKey
	}
	return nil
}

// Reconciler brings one holder of an identity in line with its spec and with the other holders.
// It is the same for every kind of holder.
type Reconciler struct {
	opts ReconcilerOptions
}

// NewReconciler returns a reconciler for the holders of one kind.
func NewReconciler(opts ReconcilerOptions) (*Reconciler, error) {
	if err := opts.validate(); err != nil {
		return nil, fmt.Errorf("invalid identity reconciler options: %w", err)
	}
	return &Reconciler{opts: opts}, nil
}

// Result tells the caller how to go on after a pass.
type Result struct {
	// SpecChanged is set when spec or metadata of the holder were changed.
	// Spec and status cannot be written together:
	// the caller writes the holder and leaves the status to the next pass.
	SpecChanged bool
}

// pass is the state of one reconciliation of one holder.
type pass struct {
	holder    Holder
	reference HolderReference
	cluster   logicalcluster.Name
	spec      identityv1alpha1.HolderSpec
	hash      string

	// secret is a copy of the identity secret that may be changed, nil without one.
	secret *corev1.Secret
	// master and next are the keys in the secret, legacy is the key derived from its legacy entry.
	// Each is nil when the secret does not have it.
	master, legacy, next ed25519.PrivateKey

	// stored is what the holder published before this pass.
	stored Record
	// others are the other holders of the identity.
	others []Published
	// records is everything the state is merged from.
	records      []Record
	platformKeys []ed25519.PublicKey
	state        State

	// membersDigest is the digest of the spec.identity.members this holder acted on.
	membersDigest string

	// problems lists the parts of spec.identity that did not take effect.
	problems []string
}

// Reconcile runs one pass over the holder and changes it in place.
// A problem with the identity itself is reported in the conditions of the holder, not as an error.
func (reconciler *Reconciler) Reconcile(ctx context.Context, holder Holder) (Result, error) {
	reference := holder.Reference()
	run := &pass{
		holder:    holder,
		reference: reference,
		cluster:   logicalcluster.Name(reference.Cluster),
		spec:      holder.IdentitySpec(),
		stored:    RecordFromAPI(holder.IdentityStatus()),
	}

	if !holder.GetDeletionTimestamp().IsZero() {
		return reconciler.reconcileDeletion(run)
	}

	if ref := holder.SecretRef(); ref != nil {
		secret, err := reconciler.opts.GetSecret(ctx, run.cluster, ref.Namespace, ref.Name)
		if apierrors.IsNotFound(err) {
			markInvalidf(holder, identityv1alpha1.IdentityVerificationFailedReason, "%v", err)
			return Result{}, nil
		}
		if err != nil {
			return Result{}, fmt.Errorf("getting identity secret %s|%s/%s: %w", run.cluster, ref.Namespace, ref.Name, err)
		}
		// The secret may come from an informer.
		run.secret = secret.DeepCopy()
	}

	hash, err := identityHashOf(run.spec, run.secret, holder.IdentityHash())
	if errors.Is(err, errNoIdentitySource) {
		return reconciler.createSecret(ctx, run, SecretKeyMaster)
	}
	if err != nil {
		markInvalidf(holder, identityv1alpha1.IdentityVerificationFailedReason, "%v", err)
		return Result{}, nil
	}
	run.hash = hash

	// The hash is stored in a pass of its own, before the other holders are looked at.
	// It follows from the holder alone, and the informers that list the other holders
	// may need the hashes of the core APIExports before they can sync.
	if holder.IdentityHash() == "" {
		holder.SetIdentityHash(hash)
		return Result{}, nil
	}

	if err := run.readKeys(); err != nil {
		markInvalidf(holder, identityv1alpha1.IdentityVerificationFailedReason, "%v", err)
		return Result{}, nil
	}

	if err := reconciler.resolve(run); err != nil {
		return Result{}, err
	}

	result, err := reconciler.reconcileKeys(ctx, run)
	if err != nil || result.SpecChanged {
		return result, err
	}
	if run.reconcileFinalizer() {
		return Result{SpecChanged: true}, nil
	}

	// From here on only the status is changed.
	if err := run.sign(); err != nil {
		return Result{}, err
	}
	if err := run.storeStatus(); err != nil {
		return Result{}, err
	}
	run.setConditions()
	return Result{}, nil
}

// errNoIdentitySource means the holder names no identity and has no secret to take one from.
var errNoIdentitySource = errors.New("holder has no identity secret")

// identityHashOf returns the identity hash the holder is to have.
// current is the hash the holder has already, which never changes.
func identityHashOf(spec identityv1alpha1.HolderSpec, secret *corev1.Secret, current string) (string, error) {
	hash, err := wantedIdentityHash(spec, secret, current)
	if err != nil {
		return "", err
	}
	if current != "" && current != hash {
		return "", fmt.Errorf("hash mismatch: identity hash %q must match status.identityHash %q", hash, current)
	}
	return hash, nil
}

func wantedIdentityHash(spec identityv1alpha1.HolderSpec, secret *corev1.Secret, current string) (string, error) {
	switch {
	case spec.Hash != "" && len(spec.MasterKey) > 0:
		return "", errors.New("spec.identity.hash and spec.identity.masterKey are mutually exclusive")
	case spec.Hash != "":
		return spec.Hash, nil
	case len(spec.MasterKey) > 0:
		if len(spec.MasterKey) != ed25519.PublicKeySize {
			return "", fmt.Errorf("spec.identity.masterKey has %d bytes, expected %d", len(spec.MasterKey), ed25519.PublicKeySize)
		}
		return NativeHash(spec.MasterKey), nil
	case secret == nil:
		return "", errNoIdentitySource
	}

	if len(secret.Data[apisv1alpha1.SecretKeyAPIExportIdentity]) > 0 {
		return IdentityHash(secret)
	}
	// After a transition the master key in the secret is not the anchor any more,
	// so the hash cannot be computed from it a second time.
	if current != "" {
		return current, nil
	}
	master, err := ReadKey(secret, SecretKeyMaster)
	if err != nil {
		return "", fmt.Errorf("identity secret has neither data.%s nor data.%s: %w", apisv1alpha1.SecretKeyAPIExportIdentity, SecretKeyMaster, err)
	}
	return NativeHash(PublicKey(master)), nil
}

// readKeys reads the keys of the identity secret.
func (run *pass) readKeys() error {
	if run.secret == nil {
		return nil
	}

	var err error
	if run.master, err = ReadKey(run.secret, SecretKeyMaster); err != nil && !errors.Is(err, ErrNoKey) {
		return err
	}
	if run.next, err = ReadKey(run.secret, SecretKeyNextMaster); err != nil && !errors.Is(err, ErrNoKey) {
		return err
	}
	if run.legacy, err = LegacyMasterKey(run.secret); err != nil && !errors.Is(err, ErrNoKey) {
		return err
	}
	return nil
}

// resolve merges what this holder knows with what the other holders publish.
func (reconciler *Reconciler) resolve(run *pass) error {
	holders, err := reconciler.opts.Holders(run.hash)
	if err != nil {
		return fmt.Errorf("listing holders of identity %q: %w", run.hash, err)
	}

	run.records = []Record{
		run.stored,
		{Anchor: run.ownAnchor()},
		run.intake(),
	}
	for _, holder := range holders {
		if holder.Reference == run.reference {
			continue
		}
		run.others = append(run.others, holder)
		run.records = append(run.records, holder.Record)
	}
	run.platformKeys = reconciler.opts.PlatformKeys
	run.state = Merge(run.hash, run.records, run.platformKeys)
	return nil
}

// ownAnchor returns the anchor this holder can vouch for by itself, nil when it cannot.
func (run *pass) ownAnchor() ed25519.PublicKey {
	if len(run.spec.MasterKey) == ed25519.PublicKeySize && NativeHash(run.spec.MasterKey) == run.hash {
		return run.spec.MasterKey
	}
	if run.master != nil && NativeHash(PublicKey(run.master)) == run.hash {
		return PublicKey(run.master)
	}
	// Whoever has the legacy key of the hash derives the one true first master key.
	if run.legacy != nil {
		if hash, err := IdentityHash(run.secret); err == nil && hash == run.hash {
			return PublicKey(run.legacy)
		}
	}
	return nil
}

// intake returns the signed parts of spec.identity as a record. Nothing in it is verified yet.
func (run *pass) intake() Record {
	record := Record{}
	if run.spec.Statement != nil {
		record.Evidence = []SignedStatement{StatementFromAPI(*run.spec.Statement)}
	}
	if run.spec.Certification != nil {
		record.Certification = new(CertificationFromAPI(*run.spec.Certification))
	}
	if run.spec.Recovery != nil {
		record.Recovery = new(RecoveryFromAPI(*run.spec.Recovery))
	}
	return record
}

// currentKey returns the key of this holder that is the master key of the identity, nil without one.
func (run *pass) currentKey() ed25519.PrivateKey {
	for _, key := range []ed25519.PrivateKey{run.master, run.legacy} {
		if key != nil && PublicKey(key).Equal(run.state.MasterKey) {
			return key
		}
	}
	return nil
}

// createSecret generates a key into a new identity secret and points the holder at it.
func (reconciler *Reconciler) createSecret(ctx context.Context, run *pass, entry string) (Result, error) {
	reconciler.opts.EnsureNamespace(ctx, run.cluster)

	name := run.holder.GetName()
	_, err := reconciler.opts.GetSecret(ctx, run.cluster, reconciler.opts.SecretNamespace, name)
	if err != nil && !apierrors.IsNotFound(err) {
		return Result{}, fmt.Errorf("checking for identity secret %s|%s/%s: %w", run.cluster, reconciler.opts.SecretNamespace, name, err)
	}
	if apierrors.IsNotFound(err) {
		key, err := reconciler.opts.GenerateKey()
		if err != nil {
			markInvalidf(run.holder, identityv1alpha1.IdentityGenerationFailedReason, "Error generating identity key: %v", err)
			return Result{}, err
		}
		secret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   reconciler.opts.SecretNamespace,
				Name:        name,
				Annotations: map[string]string{logicalcluster.AnnotationKey: run.cluster.String()},
			},
		}
		WriteKey(secret, entry, key)

		klog.FromContext(ctx).V(2).Info("creating identity secret", "namespace", secret.Namespace, "name", secret.Name)
		if err := reconciler.opts.CreateSecret(ctx, run.cluster.Path(), secret); err != nil {
			markInvalidf(run.holder, identityv1alpha1.IdentityGenerationFailedReason, "Error creating identity secret: %v", err)
			return Result{}, fmt.Errorf("creating identity secret %s|%s/%s: %w", run.cluster, secret.Namespace, secret.Name, err)
		}
	}

	run.holder.SetSecretRef(&corev1.SecretReference{
		Namespace: reconciler.opts.SecretNamespace,
		Name:      name,
	})
	return Result{SpecChanged: true}, nil
}

func (reconciler *Reconciler) updateSecret(ctx context.Context, run *pass) error {
	if err := reconciler.opts.UpdateSecret(ctx, run.cluster.Path(), run.secret); err != nil {
		return fmt.Errorf("updating identity secret %s|%s/%s: %w", run.cluster, run.secret.Namespace, run.secret.Name, err)
	}
	return nil
}

// reconcileKeys moves the keys in the secret along:
// a requested key is generated, a key that became the master key is promoted,
// a superseded key is deleted.
func (reconciler *Reconciler) reconcileKeys(ctx context.Context, run *pass) (Result, error) {
	_, requested := run.holder.GetAnnotations()[identityv1alpha1.NewMasterKeyAnnotation]

	if run.next != nil && PublicKey(run.next).Equal(run.state.MasterKey) {
		// The request is taken back first. Promoting first would leave a holder
		// that has the master key and still asks for a new one: a second replacement.
		if requested {
			annotations := run.holder.GetAnnotations()
			delete(annotations, identityv1alpha1.NewMasterKeyAnnotation)
			run.holder.SetAnnotations(annotations)
			return Result{SpecChanged: true}, nil
		}
		if err := PromoteNextKey(run.secret); err != nil {
			return Result{}, err
		}
		if err := reconciler.updateSecret(ctx, run); err != nil {
			return Result{}, err
		}
		run.master, run.next = run.next, nil
	}

	// The key is deleted only after the transition away from it is stored by this holder.
	if run.master != nil && run.transitionFrom(PublicKey(run.master)) {
		DeleteKey(run.secret, SecretKeyMaster)
		if err := reconciler.updateSecret(ctx, run); err != nil {
			return Result{}, err
		}
		run.master = nil
	}

	if !requested || run.next != nil {
		return Result{}, nil
	}
	if run.secret == nil {
		return reconciler.createSecret(ctx, run, SecretKeyNextMaster)
	}
	key, err := reconciler.opts.GenerateKey()
	if err != nil {
		return Result{}, err
	}
	WriteKey(run.secret, SecretKeyNextMaster, key)
	if err := reconciler.updateSecret(ctx, run); err != nil {
		return Result{}, err
	}
	run.next = key
	return Result{}, nil
}

// transitionFrom reports whether this holder stored a transition signed by the key.
func (run *pass) transitionFrom(key ed25519.PublicKey) bool {
	return slices.ContainsFunc(run.stored.Chain, func(transition SignedStatement) bool {
		return transition.MasterKey.Equal(key)
	})
}

// reconcileDeletion lets a deleted holder go once its handover is safe.
func (reconciler *Reconciler) reconcileDeletion(run *pass) (Result, error) {
	if !slices.Contains(run.holder.GetFinalizers(), identityv1alpha1.HandoverFinalizer) {
		return Result{}, nil
	}

	holders, err := reconciler.opts.Holders(run.holder.IdentityHash())
	if err != nil {
		return Result{}, fmt.Errorf("listing holders of identity %q: %w", run.holder.IdentityHash(), err)
	}
	for _, holder := range holders {
		if holder.Reference != run.reference {
			run.others = append(run.others, holder)
		}
	}
	if run.handoverPending() {
		return Result{}, nil
	}
	run.setFinalizer(false)
	return Result{SpecChanged: true}, nil
}

// reconcileFinalizer keeps the handover finalizer on the holder
// from before it signs the transition to its successor until another holder stores it.
// It reports whether the finalizers changed.
func (run *pass) reconcileFinalizer() bool {
	has := slices.Contains(run.holder.GetFinalizers(), identityv1alpha1.HandoverFinalizer)
	successor, _ := run.successorDue()
	want := run.handoverPending() || successor != nil
	if has == want {
		return false
	}
	run.setFinalizer(want)
	return true
}

func (run *pass) setFinalizer(present bool) {
	finalizers := slices.DeleteFunc(slices.Clone(run.holder.GetFinalizers()), func(finalizer string) bool {
		return finalizer == identityv1alpha1.HandoverFinalizer
	})
	if present {
		finalizers = append(finalizers, identityv1alpha1.HandoverFinalizer)
	}
	run.holder.SetFinalizers(finalizers)
}

// handoverPending reports whether this holder stored a transition to its successor
// that no other holder stores yet. Deleting the holder now would lose the transition.
func (run *pass) handoverPending() bool {
	if run.spec.Successor == nil || len(run.others) == 0 {
		return false
	}
	for _, transition := range run.stored.Chain {
		if !transition.NextMasterKey.Equal(ed25519.PublicKey(run.spec.Successor.MasterKey)) {
			continue
		}
		return !slices.ContainsFunc(run.others, func(other Published) bool {
			return slices.ContainsFunc(other.Record.Chain, func(kept SignedStatement) bool {
				return sameStatement(kept, transition)
			})
		})
	}
	return false
}
