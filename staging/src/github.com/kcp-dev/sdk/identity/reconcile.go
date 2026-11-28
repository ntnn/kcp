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
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"

	corev1 "k8s.io/api/core/v1"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
)

// ReconcilerOptions configures the Reconciler.
// Expects functions rather than discrete types to write tests without mocking.
type ReconcilerOptions struct {
	// GetSecret reads the secret of a holder.
	GetSecret func(ctx context.Context, cluster logicalcluster.Name, namespace, name string) (*corev1.Secret, error)
	// UpdateSecret stores a changed secret of a holder.
	UpdateSecret func(ctx context.Context, cluster logicalcluster.Path, secret *corev1.Secret) error
	// Resolver tells what the other holders of an identity store.
	Resolver *Resolver
	// Random is the source of new keys, crypto/rand by default.
	Random io.Reader
}

func (opts *ReconcilerOptions) validate() error {
	if opts.GetSecret == nil {
		return errors.New("missing GetSecret")
	}
	if opts.UpdateSecret == nil {
		return errors.New("missing UpdateSecret")
	}
	if opts.Resolver == nil {
		return errors.New("missing Resolver")
	}
	if opts.Random == nil {
		opts.Random = rand.Reader
	}
	return nil
}

// Reconciler keeps the log of the identity of a holder: it starts the log,
// merges what other holders store, rotates, hands over and takes recoveries in.
// It is the same for every kind of holder.
type Reconciler struct {
	opts ReconcilerOptions
}

// NewReconciler returns the reconciler shared by the controllers of all holder kinds.
func NewReconciler(opts ReconcilerOptions) (*Reconciler, error) {
	if err := opts.validate(); err != nil {
		return nil, fmt.Errorf("invalid identity reconciler options: %w", err)
	}
	return &Reconciler{opts: opts}, nil
}

// Reconcile brings the status, the conditions and the handover finalizer of holder
// in line with its spec, its secret and the log of its identity.
// It changes either the metadata or the status of holder in one call, never both.
// A holder that cannot serve is reported on its conditions, not as an error.
func (reconciler *Reconciler) Reconcile(ctx context.Context, holder Holder) error {
	reference := holder.Reference()
	run := &pass{
		opts:      reconciler.opts,
		holder:    holder,
		reference: reference,
		cluster:   logicalcluster.Name(reference.Cluster),
		spec:      holder.Spec(),
		platform:  reconciler.opts.Resolver.Platform(),
	}
	if err := run.reconcile(ctx); err != nil {
		return fmt.Errorf("reconciling identity of %s %s|%s: %w", reference.Resource, reference.Cluster, reference.Name, err)
	}
	return nil
}

// pass holds what one Reconcile call resolved, so steps hand values to later steps.
type pass struct {
	opts      ReconcilerOptions
	holder    Holder
	reference HolderReference
	cluster   logicalcluster.Name
	spec      identityv1alpha1.HolderSpec
	platform  Platform

	secret *corev1.Secret
	keys   Keys

	hash       string
	resolution Resolution
	log        Log
	// state is what log says, known tells whether there is a log at all.
	state State
	known bool
}

func (run *pass) reconcile(ctx context.Context) error {
	if run.holder.Meta().GetDeletionTimestamp() != nil {
		return run.reconcileDeletion()
	}

	if proceed := run.loadKeys(ctx); !proceed {
		return nil
	}
	proceed, err := run.resolveHash(ctx)
	if err != nil || !proceed {
		return err
	}
	proceed, err = run.loadLog()
	if err != nil || !proceed {
		return err
	}
	if proceed := run.reconcileFinalizer(); !proceed {
		return nil
	}

	if err := run.retireKeys(ctx); err != nil {
		return err
	}
	if err := run.ensureSpare(ctx); err != nil {
		return err
	}
	if err := run.rotate(); err != nil {
		return err
	}
	run.store()
	run.markConditions()
	return nil
}

// reconcileDeletion releases the handover finalizer of a holder that is being deleted once
// its successor stores the handover event. Nothing else is done for such a holder, and
// nothing of it is needed: its secret may be gone already.
func (run *pass) reconcileDeletion() error {
	meta := run.holder.Meta()
	finalizers := meta.GetFinalizers()
	if !slices.Contains(finalizers, identityv1alpha1.HandoverFinalizer) {
		return nil
	}

	if hash := run.holder.IdentityHash(); hash != "" {
		resolution, err := run.opts.Resolver.Resolve(hash)
		if err != nil {
			return err
		}
		run.resolution = resolution
	}
	if run.handoverPending() {
		return nil
	}
	meta.SetFinalizers(slices.DeleteFunc(slices.Clone(finalizers), func(finalizer string) bool {
		return finalizer == identityv1alpha1.HandoverFinalizer
	}))
	return nil
}

// loadKeys reads the secret of the holder. A missing or malformed secret is reported
// on the holder and not retried: the holder is reconciled again when the secret changes.
func (run *pass) loadKeys(ctx context.Context) bool {
	secretRef := run.holder.SecretRef()
	if secretRef == nil {
		run.refuse(apisv1alpha2.IdentityVerificationFailedReason, "no identity secret is referenced")
		return false
	}
	secret, err := run.opts.GetSecret(ctx, run.cluster, secretRef.Namespace, secretRef.Name)
	if err != nil {
		run.refuse(apisv1alpha2.IdentityVerificationFailedReason, "%v", err)
		return false
	}
	run.secret = secret.DeepCopy()
	run.keys, err = ReadKeys(run.secret)
	if err != nil {
		run.refuse(apisv1alpha2.IdentityVerificationFailedReason, "%v", err)
		return false
	}
	return true
}

// resolveHash finds the identity of the holder: the one it joins, the one of its secret,
// the one it has, or a new one. The hash never changes once it is set.
func (run *pass) resolveHash(ctx context.Context) (bool, error) {
	claimed := run.holder.IdentityHash()
	inception, stored := run.keys.Inception()

	switch {
	case run.spec.Hash != "":
		run.hash = run.spec.Hash
	case run.keys.Legacy():
		run.hash = hexDigest(run.keys.legacy)
	case stored:
		digest, err := Digest(inception)
		if err != nil {
			return false, err
		}
		run.hash = digest
	case claimed != "":
		run.hash = claimed
	default:
		digest, err := run.incept(ctx)
		if err != nil {
			return false, err
		}
		run.hash = digest
	}

	if claimed != "" && claimed != run.hash {
		run.refuse(apisv1alpha2.IdentityVerificationFailedReason,
			"hash mismatch: identity hash %q must match status.identityHash %q", run.hash, claimed)
		return false, nil
	}
	return true, nil
}

// incept starts the log of a native identity and returns its hash. The inception event,
// the next key and the shared member key are stored in the secret in one update, so every
// holder that references the secret starts the same log. The inception key signs the
// event and is never stored.
func (run *pass) incept(ctx context.Context) (string, error) {
	next, err := run.addSpare(Log{})
	if err != nil {
		return "", err
	}
	sharedMember, err := AddSharedMemberKey(run.secret, run.opts.Random)
	if err != nil {
		return "", err
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := io.ReadFull(run.opts.Random, seed); err != nil {
		return "", fmt.Errorf("generating inception key: %w", err)
	}
	private := ed25519.NewKeyFromSeed(seed)

	event, err := Sign(Event{Inception: &Inception{
		Version:         FormatVersion,
		Algorithm:       AlgorithmEd25519SHA256,
		PublicKey:       publicOf(private),
		NextKeyDigests:  []string{next},
		Members:         run.desiredMembers(),
		SharedMemberKey: sharedMember,
	}}, private)
	if err != nil {
		return "", err
	}
	if err := SetInception(run.secret, event); err != nil {
		return "", err
	}
	if err := run.updateSecret(ctx); err != nil {
		return "", err
	}
	return Digest(event)
}

// ownsHash tells whether the secret of the holder is the origin of the hash:
// the hash is the digest of its legacy key, or of the inception event it stores.
func (run *pass) ownsHash(inception Event) bool {
	if run.keys.Legacy() {
		return hexDigest(run.keys.legacy) == run.hash
	}
	digest, err := Digest(inception)
	return err == nil && digest == run.hash
}

// loadLog merges what the holder stores, what the other holders store, the inception
// event of its secret and the sealed recoveries of its spec, and verifies the result.
func (run *pass) loadLog() (bool, error) {
	resolution, err := run.opts.Resolver.Resolve(run.hash)
	if err != nil {
		return false, err
	}
	run.resolution = resolution

	logs := []Log{
		LogFromStatus(run.holder.Status()),
		resolution.Log,
		{Events: sealedIntake(run.hash, run.platform, EventsFromAPI(run.spec.Recovery))},
	}
	if inception, stored := run.keys.Inception(); stored && run.ownsHash(inception) {
		logs = append(logs, Log{Events: []Event{inception}})
	}

	run.log = Merge(run.hash, run.platform, logs...)
	if len(run.log.Events) == 0 && len(run.log.Fork) == 0 {
		return true, nil
	}

	run.state, err = Verify(run.hash, run.log, run.platform)
	if err != nil {
		run.refuse(identityv1alpha1.LogInvalidReason, "%v", err)
		return false, nil
	}
	run.known = true
	return true, nil
}

// reconcileFinalizer keeps the holder while its successor has not stored the handover event.
// It returns false when the metadata changed: metadata and status are never changed together.
func (run *pass) reconcileFinalizer() bool {
	meta := run.holder.Meta()
	finalizers := meta.GetFinalizers()
	has := slices.Contains(finalizers, identityv1alpha1.HandoverFinalizer)
	// The finalizer is set before the handover event is written,
	// so that no deletion slips in between.
	wanted := run.handoverPending() || run.wantsHandover()

	if wanted && !has {
		meta.SetFinalizers(append(slices.Clone(finalizers), identityv1alpha1.HandoverFinalizer))
		return false
	}
	if !wanted && has {
		meta.SetFinalizers(slices.DeleteFunc(slices.Clone(finalizers), func(finalizer string) bool {
			return finalizer == identityv1alpha1.HandoverFinalizer
		}))
		return false
	}
	return true
}

// handoverPending tells whether the last event the holder stores hands over
// to the successor of its spec and that successor does not store the event yet.
func (run *pass) handoverPending() bool {
	if run.spec.Successor == nil {
		return false
	}
	stored := LogFromStatus(run.holder.Status())
	if len(stored.Events) == 0 {
		return false
	}
	last := stored.Events[len(stored.Events)-1]
	head, err := last.header()
	if err != nil || !slices.Contains(head.nextKeyDigests, run.spec.Successor.KeyDigest) {
		return false
	}
	digest, err := Digest(last)
	if err != nil {
		return false
	}
	return !run.resolution.Holds(ReferenceFromAPI(run.spec.Successor.Holder), digest)
}

// retireKeys deletes the keys that an event before the last one committed to.
func (run *pass) retireKeys(ctx context.Context) error {
	if !DropKeys(run.secret, run.keys.Retired(run.log)) {
		return nil
	}
	return run.updateSecret(ctx)
}

// ensureSpare keeps one key in the secret that no event committed to: the key
// a handover, a recovery or the next rotation of the holder commits to.
func (run *pass) ensureSpare(ctx context.Context) error {
	if discarded := run.discardedSpare(); discarded != "" {
		// Dropped and generated in one update of the secret: the status
		// never names a key the secret does not have.
		DropKeys(run.secret, []string{discarded})
		if _, err := AddKey(run.secret, run.opts.Random); err != nil {
			return err
		}
		return run.updateSecret(ctx)
	}
	if _, found := run.keys.Spare(run.log); found {
		return nil
	}
	// A published digest whose key is gone was moved out by the owner.
	// Generating another key would silently replace it.
	if published := run.publishedSpare(); published != "" && !committedBy(run.log.Events)[published] {
		return nil
	}
	if _, err := run.addSpare(run.log); err != nil {
		return err
	}
	return run.updateSecret(ctx)
}

// addSpare returns the digest of a key no event of log committed to. It generates one
// into the secret if needed; the caller stores the secret before the digest is used anywhere.
func (run *pass) addSpare(log Log) (string, error) {
	if spare, found := run.keys.Spare(log); found {
		return spare, nil
	}
	return AddKey(run.secret, run.opts.Random)
}

func (run *pass) updateSecret(ctx context.Context) error {
	if err := run.opts.UpdateSecret(ctx, run.cluster.Path(), run.secret); err != nil {
		return fmt.Errorf("updating identity secret %s/%s: %w", run.secret.Namespace, run.secret.Name, err)
	}
	keys, err := ReadKeys(run.secret)
	if err != nil {
		return err
	}
	run.keys = keys
	return nil
}

// discardedSpare returns the digest of the published spare key the owner asks to
// replace, empty without such a request. A key an event committed to is no spare
// any more and is never discarded: only an event passes it over.
func (run *pass) discardedSpare() string {
	published := run.publishedSpare()
	if published == "" || committedBy(run.log.Events)[published] {
		return ""
	}
	if run.holder.Meta().GetAnnotations()[identityv1alpha1.ReplaceSuccessorKeyAnnotation] != published {
		return ""
	}
	return published
}

// publishedSpare returns the spare key digest the status of the holder has.
func (run *pass) publishedSpare() string {
	status := run.holder.Status()
	if status == nil {
		return ""
	}
	return status.SuccessorKeyDigest
}

// rotate appends a rotate event when the spec or the rotate annotation asks for one
// and the holder has a key the last event committed to.
func (run *pass) rotate() error {
	target := run.holder.Conditions()
	if !run.known || !run.state.Valid() || !run.wantsRotation() {
		conditions.MarkTrue(target, identityv1alpha1.KeyAvailable)
		return nil
	}
	if run.state.Sequence+1 >= MaxEvents {
		return nil
	}

	signer, authorised := run.keys.Committed(run.state.NextKeyDigests)
	spare, spared := run.keys.Spare(run.log)
	if !authorised || !spared {
		conditions.MarkFalse(target, identityv1alpha1.KeyAvailable, identityv1alpha1.KeyMissingReason,
			conditionsv1alpha1.ConditionSeverityError,
			"the identity secret has no key for the next key digests of the log or no spare key; a missing key is not generated again")
		return nil
	}
	conditions.MarkTrue(target, identityv1alpha1.KeyAvailable)

	next := []string{spare}
	if run.successorNamed() && run.spec.Successor.KeyDigest != spare {
		next = []string{run.spec.Successor.KeyDigest, spare}
	}
	sharedMemberKey := run.state.SharedMemberKey
	if run.spec.RevokeSharedSecret {
		sharedMemberKey = nil
	}

	event, err := Sign(Event{Rotate: &Rotate{
		Version:         FormatVersion,
		Algorithm:       AlgorithmEd25519SHA256,
		Sequence:        run.state.Sequence + 1,
		Previous:        run.state.Head,
		PublicKey:       publicOf(signer),
		NextKeyDigests:  next,
		Members:         run.eventMembers(),
		SharedMemberKey: sharedMemberKey,
	}}, signer)
	if err != nil {
		return err
	}

	log := Log{Events: append(slices.Clone(run.log.Events), event)}
	state, err := Verify(run.hash, log, run.platform)
	if err != nil {
		return fmt.Errorf("rotate event does not verify: %w", err)
	}
	run.log, run.state = log, state
	return nil
}

// wantsRotation tells whether a rotate event is due.
func (run *pass) wantsRotation() bool {
	// The annotation is the owner asking: any holder with a committed key may answer.
	if run.holder.Meta().GetAnnotations()[identityv1alpha1.RotateAnnotation] == strconv.FormatInt(run.state.Sequence, 10) {
		return true
	}
	if !run.writer() {
		return false
	}
	if run.spec.RevokeSharedSecret && len(run.state.SharedMemberKey) > 0 {
		return true
	}
	// More than one committed key is a handover to this holder:
	// taking over drops the reserve key of the old holder.
	if len(run.state.NextKeyDigests) > 1 {
		return true
	}
	// An untouched legacy identity names no member, every holder of its secret has
	// authority. Rotating without being asked would have all of them fork the log.
	untouched := len(run.spec.Members) == 0 && len(run.state.Members) == 0
	return !untouched && !slices.Equal(run.eventMembers(), run.state.Members)
}

// writer tells whether the holder acts on its spec without being asked: it has a key
// the last event committed to and is the first member of that event, or the log names
// no member yet. Holders that share one secret have the same keys; without this rule
// each would rewrite the members of the other.
func (run *pass) writer() bool {
	if !run.known || !run.state.Valid() {
		return false
	}
	if _, authorised := run.keys.Committed(run.state.NextKeyDigests); !authorised {
		return false
	}
	return len(run.state.Members) == 0 || run.state.Members[0] == run.reference
}

// wantsHandover tells whether the holder is about to write an event
// that commits to the key of the successor of its spec.
func (run *pass) wantsHandover() bool {
	return run.writer() && run.successorNamed() &&
		!slices.Contains(run.state.NextKeyDigests, run.spec.Successor.KeyDigest)
}

// successorNamed tells whether the spec names a successor that is also a member.
// Authority is only handed to a holder that serves the identity.
func (run *pass) successorNamed() bool {
	if run.spec.Successor == nil {
		return false
	}
	return slices.Contains(run.desiredMembers(), ReferenceFromAPI(run.spec.Successor.Holder))
}

// desiredMembers returns the members the spec of the holder asks for:
// the holder itself, then the members of its spec.
func (run *pass) desiredMembers() []HolderReference {
	members := []HolderReference{run.reference}
	for _, member := range run.spec.Members {
		reference := ReferenceFromAPI(member)
		if len(members) < MaxMembers && !slices.Contains(members, reference) {
			members = append(members, reference)
		}
	}
	return members
}

// eventMembers returns the members an event of this holder names. The first member
// is the holder that acts on its spec next: the successor in a handover, else the holder.
func (run *pass) eventMembers() []HolderReference {
	members := run.desiredMembers()
	if !run.successorNamed() {
		return members
	}
	successor := ReferenceFromAPI(run.spec.Successor.Holder)
	ordered := []HolderReference{successor}
	for _, member := range members {
		if member != successor {
			ordered = append(ordered, member)
		}
	}
	return ordered
}

// store writes the hash, the log and what the holder publishes of its keys to its status.
func (run *pass) store() {
	status := &identityv1alpha1.HolderStatus{}
	if spare, found := run.keys.Spare(run.log); found {
		status.SuccessorKeyDigest = spare
	} else {
		status.SuccessorKeyDigest = run.publishedSpare()
	}

	var proof *identityv1alpha1.SharedMemberProof
	member := false
	if run.known {
		proof = run.sharedMemberProof()
		member = run.state.Valid() && (run.state.Names(run.reference) || proof != nil)
	}

	// The hash in a status is what other holders are looked up by. It is written when
	// the holder has the legacy key the hash is made of, or when the log makes the
	// holder a member. Naming a hash in a spec or copying a public inception event
	// into a secret gives a holder no claim on it.
	legacy := run.keys.Legacy() && hexDigest(run.keys.legacy) == run.hash
	if run.holder.IdentityHash() == "" && !legacy && !member {
		run.holder.SetStatus(status)
		return
	}

	status.Log = EventsToAPI(run.log.Events)
	status.Fork = EventsToAPI(run.log.Fork)
	if run.known {
		status.LogStatus = identityv1alpha1.LogStatus(run.state.Kind)
		status.SharedMemberProof = proof
	}

	run.holder.SetIdentityHash(run.hash)
	run.holder.SetStatus(status)
}

// sharedMemberProof proves membership of a holder whose secret has
// the shared member key the log still carries.
func (run *pass) sharedMemberProof() *identityv1alpha1.SharedMemberProof {
	private, found := run.keys.SharedMember()
	if !found || !slices.Equal(publicOf(private), run.state.SharedMemberKey) {
		return nil
	}
	proof, err := SignSharedMember(run.hash, run.reference, private)
	if err != nil {
		return nil
	}
	return &identityv1alpha1.SharedMemberProof{Signature: proof.Signature}
}

// markConditions reports whether the holder serves its identity and the state of the log.
func (run *pass) markConditions() {
	target := run.holder.Conditions()
	valid := run.holder.ValidCondition()

	if !run.known {
		conditions.MarkFalse(target, valid, identityv1alpha1.NotMemberReason, conditionsv1alpha1.ConditionSeverityError,
			"no log of identity %s is known", run.hash)
		return
	}

	switch {
	case !run.state.Valid():
		conditions.MarkFalse(target, valid, identityv1alpha1.ForkedReason, conditionsv1alpha1.ConditionSeverityError,
			"the log of identity %s holds competing events after position %d; a recovery sealed in the platform log is needed",
			run.hash, run.state.Sequence)
	case !isMember(run.state, run.holder):
		conditions.MarkFalse(target, valid, identityv1alpha1.NotMemberReason, conditionsv1alpha1.ConditionSeverityError,
			"the log of identity %s does not name this holder as member", run.hash)
	default:
		conditions.MarkTrue(target, valid)
	}

	if run.state.Kind == KindUnverified {
		conditions.MarkFalse(target, identityv1alpha1.LogVerified, identityv1alpha1.LogUncertifiedReason,
			conditionsv1alpha1.ConditionSeverityWarning,
			"identity %s is a legacy identity the platform log does not certify", run.hash)
	} else {
		conditions.MarkTrue(target, identityv1alpha1.LogVerified)
	}

	if len(run.log.Events) >= MaxEvents {
		conditions.MarkFalse(target, identityv1alpha1.LogHasCapacity, identityv1alpha1.LogFullReason,
			conditionsv1alpha1.ConditionSeverityWarning,
			"the log of identity %s holds the maximum of %d events; only a recovery continues it", run.hash, MaxEvents)
	} else {
		conditions.MarkTrue(target, identityv1alpha1.LogHasCapacity)
	}
}

// refuse reports on the holder why it does not serve an identity.
func (run *pass) refuse(reason, messageFormat string, messageArgs ...any) {
	conditions.MarkFalse(run.holder.Conditions(), run.holder.ValidCondition(), reason,
		conditionsv1alpha1.ConditionSeverityError, messageFormat, messageArgs...)
}

// sealedIntake returns the events of a spec that may enter a log: every recovery event
// the platform log seals for hash, and the events of the chain below it.
// Anything else in a spec is ignored. An inception event taken from a spec would let
// any user start a log for a legacy identity.
func sealedIntake(hash string, platform Platform, events []Event) []Event {
	byDigest := map[string]Event{}
	for _, event := range events {
		if digest, err := Digest(event); err == nil {
			byDigest[digest] = event
		}
	}

	taken := map[string]bool{}
	var intake []Event
	for digest, event := range byDigest {
		if event.Recovery == nil {
			continue
		}
		if _, sealed := platform.recovery(hash, event.Recovery.Sequence, digest); !sealed {
			continue
		}
		for !taken[digest] {
			taken[digest] = true
			intake = append(intake, event)

			head, err := event.header()
			if err != nil {
				break
			}
			previous, found := byDigest[head.previous]
			if !found {
				break
			}
			event, digest = previous, head.previous
		}
	}
	return intake
}
