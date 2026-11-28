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

package plugin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/cli-runtime/pkg/genericclioptions"
	"k8s.io/cli-runtime/pkg/printers"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/identity"
)

// GetOptions are the options of the command that shows the state of an identity.
type GetOptions struct {
	*HolderOptions

	// PlatformLogFile is the platform log the log of the identity is verified with.
	// A log with a recovery event or of a certified identity does not verify without it.
	PlatformLogFile string
}

// NewGetOptions returns the options with their defaults.
func NewGetOptions(streams genericclioptions.IOStreams) *GetOptions {
	return &GetOptions{HolderOptions: NewHolderOptions(streams)}
}

// BindFlags binds the options to the flags of cmd.
func (o *GetOptions) BindFlags(cmd *cobra.Command) {
	o.HolderOptions.BindFlags(cmd)
	cmd.Flags().StringVar(&o.PlatformLogFile, "platform-log-file", o.PlatformLogFile,
		"File with the platform log to verify the log of the identity with. Without it recoveries and certifications are not applied.")
}

// Run prints what the holder stores of its identity and whether it verifies.
func (o *GetOptions) Run(ctx context.Context) error {
	found, err := o.getHolder(ctx, logicalcluster.Path{}, o.Name)
	if err != nil {
		return err
	}
	var platform identity.Platform
	if o.PlatformLogFile != "" {
		log, err := readPlatformLog(o.PlatformLogFile)
		if err != nil {
			return err
		}
		if platform, err = identity.VerifyPlatform(log); err != nil {
			return err
		}
	}

	out := printers.GetNewTabWriter(o.Out)
	defer out.Flush()
	return printHolder(out, found, platform)
}

func printReferences(references []identity.HolderReference) string {
	if len(references) == 0 {
		return "<none>"
	}
	names := make([]string, 0, len(references))
	for _, reference := range references {
		names = append(names, printReference(reference))
	}
	return strings.Join(names, ", ")
}

func printReference(reference identity.HolderReference) string {
	return fmt.Sprintf("%s.%s %s|%s", reference.Resource, reference.Group, reference.Cluster, reference.Name)
}

// memberOf tells whether and why the verified log makes the holder a member.
func memberOf(state identity.State, found *holder) string {
	if !state.Valid() {
		return "no, the identity is forked"
	}
	if state.Names(found.reference) {
		return "yes, named in the log"
	}
	if proof := found.status.SharedMemberProof; proof != nil {
		if identity.VerifyShared(state, found.reference, identity.SharedMemberProof{Signature: proof.Signature}) == nil {
			return "yes, through the shared secret"
		}
	}
	return "no"
}

// printHolder prints the state of the identity of the holder, verified here
// from the log in its status: nothing is taken from its conditions.
func printHolder(out io.Writer, found *holder, platform identity.Platform) error {
	lines := [][2]string{
		{"Holder", printReference(found.reference)},
		{"Identity hash", found.hash},
	}
	if found.spec.Hash != "" {
		lines = append(lines, [2]string{"Joins identity", found.spec.Hash})
	}

	log := identity.LogFromStatus(&found.status)
	switch {
	case found.hash == "":
		lines = append(lines, [2]string{"Log", "the holder has no identity"})
	case len(log.Events) == 0 && len(log.Fork) == 0:
		lines = append(lines, [2]string{"Log", "none: the identity has no key event log"})
	default:
		state, err := identity.Verify(found.hash, log, platform)
		if err != nil {
			lines = append(lines, [2]string{"Log", fmt.Sprintf("%d events, does not verify: %v", len(log.Events), err)})
			break
		}
		verdict := "valid"
		if !state.Valid() {
			verdict = fmt.Sprintf("forked, %d competing events", len(state.Fork))
		}
		lines = append(lines,
			[2]string{"Log", fmt.Sprintf("%d events, verifies, %s", len(log.Events), verdict)},
			[2]string{"Kind", string(state.Kind)},
			[2]string{"Position", fmt.Sprint(state.Sequence)},
			[2]string{"Head", state.Head},
			[2]string{"Members", printReferences(state.Members)},
			[2]string{"Member of it", memberOf(state, found)},
			[2]string{"Next keys", fmt.Sprint(len(state.NextKeyDigests))},
		)
	}
	if found.status.LogStatus != "" {
		lines = append(lines, [2]string{"Log status", string(found.status.LogStatus)})
	}
	if found.status.SuccessorKeyDigest != "" {
		lines = append(lines, [2]string{"Successor key", found.status.SuccessorKeyDigest})
	}
	if found.spec.Successor != nil {
		lines = append(lines, [2]string{"Hands over to", printReference(identity.ReferenceFromAPI(found.spec.Successor.Holder))})
	}
	for _, condition := range found.conditions {
		value := condition.Status
		if condition.Reason != "" {
			value += " (" + condition.Reason + ")"
		}
		if condition.Message != "" {
			value += ": " + condition.Message
		}
		lines = append(lines, [2]string{condition.Type, value})
	}

	for _, line := range lines {
		if _, err := fmt.Fprintf(out, "%s:\t%s\n", line[0], line[1]); err != nil {
			return err
		}
	}
	return nil
}

// HandoverOptions are the options of the command that names a successor.
type HandoverOptions struct {
	*HolderOptions

	// SuccessorWorkspace is the absolute path of the workspace of the successor.
	SuccessorWorkspace string
	// SuccessorName is the name of the successor, the name of the holder by default.
	SuccessorName string
}

// NewHandoverOptions returns the options with their defaults.
func NewHandoverOptions(streams genericclioptions.IOStreams) *HandoverOptions {
	return &HandoverOptions{HolderOptions: NewHolderOptions(streams)}
}

// BindFlags binds the options to the flags of cmd.
func (o *HandoverOptions) BindFlags(cmd *cobra.Command) {
	o.HolderOptions.BindFlags(cmd)
	cmd.Flags().StringVar(&o.SuccessorWorkspace, "successor-workspace", o.SuccessorWorkspace,
		"Absolute path of the workspace of the successor, for example root:org:new-home.")
	cmd.Flags().StringVar(&o.SuccessorName, "successor-name", o.SuccessorName,
		"Name of the successor. Defaults to the name of the object that hands over.")
}

// Validate checks the options.
func (o *HandoverOptions) Validate() error {
	if o.SuccessorWorkspace == "" {
		return errors.New("--successor-workspace is required")
	}
	if workspace := logicalcluster.NewPath(o.SuccessorWorkspace); !workspace.IsValid() {
		return fmt.Errorf("invalid workspace path %q", o.SuccessorWorkspace)
	}
	return o.HolderOptions.Validate()
}

// Run names the successor in the spec of the holder.
// The key digest is read from the workspace of the successor itself, not from the
// copy of it the cache server has: who can write there could put a key of their own.
func (o *HandoverOptions) Run(ctx context.Context) error {
	current, err := o.getHolder(ctx, logicalcluster.Path{}, o.Name)
	if err != nil {
		return err
	}
	if current.hash == "" {
		return fmt.Errorf("%s %q has no identity to hand over", o.Resource, o.Name)
	}
	name := o.SuccessorName
	if name == "" {
		name = o.Name
	}
	successor, err := o.getHolder(ctx, logicalcluster.NewPath(o.SuccessorWorkspace), name)
	if err != nil {
		return fmt.Errorf("reading the successor in %s: %w", o.SuccessorWorkspace, err)
	}
	if successor.reference == current.reference {
		return errors.New("the successor is the object that hands over")
	}
	if successor.hash != current.hash {
		return fmt.Errorf("the successor is no member of identity %s: name it in spec.identity.members and set spec.identity.hash on it first", current.hash)
	}
	if successor.status.SuccessorKeyDigest == "" {
		return errors.New("the successor has not published a successor key yet")
	}

	reference := identity.ReferenceToAPI(successor.reference)
	err = o.patchIdentitySpec(ctx, current, map[string]any{
		"successor": map[string]any{
			"holder": map[string]any{
				"group":    reference.Group,
				"resource": reference.Resource,
				"cluster":  reference.Cluster,
				"name":     reference.Name,
			},
			"keyDigest": successor.status.SuccessorKeyDigest,
		},
	})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(o.Out, "%s %q hands identity %s over to %s with key %s.\n",
		o.Resource, o.Name, current.hash, printReference(successor.reference), successor.status.SuccessorKeyDigest)
	return err
}

// SealOptions are the options of the commands of the instance admin that seal
// something about the identity of a holder in the platform log.
type SealOptions struct {
	*HolderOptions
	PlatformOptions

	// KeyTimeout is how long a recovery waits for the holder to publish a new successor key.
	KeyTimeout time.Duration
	// LogWorkspace is the absolute path of the workspace of another object to take the
	// log to recover from, for a holder that stores none.
	LogWorkspace string
	// LogName is the name of that object, the name of the holder by default.
	LogName string
}

const (
	// defaultKeyTimeout is how long a recovery waits for a new successor key by default.
	defaultKeyTimeout = 30 * time.Second
	// keyPollInterval is how often a recovery looks for the new successor key.
	keyPollInterval = 200 * time.Millisecond
)

// NewSealOptions returns the options with their defaults.
func NewSealOptions(streams genericclioptions.IOStreams) *SealOptions {
	return &SealOptions{
		HolderOptions: NewHolderOptions(streams),
		KeyTimeout:    defaultKeyTimeout,
	}
}

// BindFlags binds the options to the flags of cmd.
func (o *SealOptions) BindFlags(cmd *cobra.Command) {
	o.HolderOptions.BindFlags(cmd)
	o.PlatformOptions.BindFlags(cmd)
}

// BindRecoverFlags binds the options of a recovery to the flags of cmd.
func (o *SealOptions) BindRecoverFlags(cmd *cobra.Command) {
	o.BindFlags(cmd)
	cmd.Flags().DurationVar(&o.KeyTimeout, "key-timeout", o.KeyTimeout,
		"How long to wait for the object to publish a new successor key for the recovery to commit to.")
	cmd.Flags().StringVar(&o.LogWorkspace, "log-workspace", o.LogWorkspace,
		"Absolute path of the workspace of another object to take the log of the identity from. "+
			"For an object that joins the identity with spec.identity.hash and never was a member of it.")
	cmd.Flags().StringVar(&o.LogName, "log-name", o.LogName,
		"Name of the object in --log-workspace. Defaults to the name of the object that is recovered to.")
}

// recoverable returns the hash of the identity the holder is recovered to and the
// chain of events the recovery event follows. The chain is verified here against
// the platform log: a status is no proof of what it holds.
// external tells that the chain is not the one the holder stores.
func (o *SealOptions) recoverable(ctx context.Context, target *holder) (hash string, chain []identity.Event, external bool, err error) {
	hash = target.hash
	if hash == "" {
		hash = target.spec.Hash
	}
	stored := target.status.Log
	if o.LogWorkspace != "" {
		name := o.LogName
		if name == "" {
			name = o.Name
		}
		source, err := o.getHolder(ctx, logicalcluster.NewPath(o.LogWorkspace), name)
		if err != nil {
			return "", nil, false, fmt.Errorf("reading the log in %s: %w", o.LogWorkspace, err)
		}
		if source.hash != hash {
			return "", nil, false, fmt.Errorf("the object in %s has identity %q, not %q", o.LogWorkspace, source.hash, hash)
		}
		stored, external = source.status.Log, true
	}
	if hash == "" || len(stored) == 0 {
		return "", nil, false, fmt.Errorf("%s %q stores no log of an identity to recover; name an object that does with --log-workspace", o.Resource, o.Name)
	}

	platformLog, err := readPlatformLog(o.LogFile)
	if err != nil {
		return "", nil, false, err
	}
	platform, err := identity.VerifyPlatform(platformLog)
	if err != nil {
		return "", nil, false, err
	}
	chain = identity.EventsFromAPI(stored)
	if _, err := identity.Verify(hash, identity.Log{Events: chain}, platform); err != nil {
		return "", nil, false, fmt.Errorf("the log to recover from does not verify: %w", err)
	}
	return hash, chain, external, nil
}

// replaceSuccessorKey asks the holder for a new successor key and returns the holder
// once it published one. Whoever has a copy of the secret has the old key: a recovery
// that commits to it would give the identity to them.
func (o *SealOptions) replaceSuccessorKey(ctx context.Context, target *holder) (*holder, error) {
	discarded := target.status.SuccessorKeyDigest
	if err := o.annotate(ctx, target, identityv1alpha1.ReplaceSuccessorKeyAnnotation, discarded); err != nil {
		return nil, err
	}
	var replaced *holder
	err := wait.PollUntilContextTimeout(ctx, keyPollInterval, o.KeyTimeout, true, func(ctx context.Context) (bool, error) {
		current, err := o.getHolder(ctx, logicalcluster.Path{}, o.Name)
		if err != nil {
			return false, err
		}
		replaced = current
		return current.status.SuccessorKeyDigest != "" && current.status.SuccessorKeyDigest != discarded, nil
	})
	if err != nil {
		return nil, fmt.Errorf("%s %q did not publish a new successor key, is its secret there: %w", o.Resource, o.Name, err)
	}
	return replaced, nil
}

// Validate checks the options.
func (o *SealOptions) Validate() error {
	if err := o.PlatformOptions.Validate(); err != nil {
		return err
	}
	return o.HolderOptions.Validate()
}

// distribute tells what is left to do with the platform log file.
func (o *SealOptions) distribute(what string, position int64) error {
	_, err := fmt.Fprintf(o.Out, "Sealed %s at position %d of the platform log.\nCopy %s to every shard and the virtual workspaces: it takes effect where the file is.\n",
		what, position, o.LogFile)
	return err
}

// Recover gives the authority over the identity to the holder: it writes a recovery
// event that follows the last event of the log the holder stores into the spec of
// the holder, and seals it in the platform log.
// The event names the holder and spec.identity.members and commits to a successor
// key the holder generates for it. What the log held after its last event, a fork,
// is replaced.
func (o *SealOptions) Recover(ctx context.Context) error {
	target, err := o.getHolder(ctx, logicalcluster.Path{}, o.Name)
	if err != nil {
		return err
	}
	if target.status.SuccessorKeyDigest == "" {
		return fmt.Errorf("%s %q has not published a key the recovery can commit to", o.Resource, o.Name)
	}
	hash, chain, external, err := o.recoverable(ctx, target)
	if err != nil {
		return err
	}
	target, err = o.replaceSuccessorKey(ctx, target)
	if err != nil {
		return err
	}

	members := []identity.HolderReference{target.reference}
	for _, member := range target.spec.Members {
		members = append(members, identity.ReferenceFromAPI(member))
	}
	recovery, err := identity.NewRecovery(chain[len(chain)-1], target.status.SuccessorKeyDigest, members)
	if err != nil {
		return err
	}
	seal, err := identity.RecoverySeal(hash, recovery)
	if err != nil {
		return err
	}

	// A holder that does not store the chain the recovery follows gets it with the
	// recovery: the holder that has it may be gone the next moment.
	intake := []identity.Event{recovery}
	if external {
		intake = append(slices.Clone(chain), recovery)
	}
	// The event goes to the holder first: without its seal it changes nothing, while
	// a seal for an event no holder has keeps the identity invalid.
	if err := o.patchIdentitySpec(ctx, target, map[string]any{"recovery": identity.EventsToAPI(intake)}); err != nil {
		return err
	}
	position, err := o.seal(seal)
	if err != nil {
		return fmt.Errorf("the recovery event is in spec.identity.recovery but not sealed: %w", err)
	}
	return o.distribute(fmt.Sprintf("the recovery of identity %s at position %d with members %s",
		hash, recovery.Recovery.Sequence, printReferences(members)), position)
}

// Certify ties the hash of the legacy identity of the holder to its log: it reads
// the secret of the holder, checks that the hash is the hash of its key, derives the
// inception event from the key and seals it in the platform log.
func (o *SealOptions) Certify(ctx context.Context) error {
	target, err := o.getHolder(ctx, logicalcluster.Path{}, o.Name)
	if err != nil {
		return err
	}
	secret, err := o.getSecret(ctx, target)
	if err != nil {
		return err
	}
	key := secret.Data[apisv1alpha1.SecretKeyAPIExportIdentity]
	if len(key) == 0 {
		return fmt.Errorf("secret %s/%s has no %q entry: only a legacy identity is certified",
			secret.Namespace, secret.Name, apisv1alpha1.SecretKeyAPIExportIdentity)
	}
	hash, err := identity.IdentityHash(secret)
	if err != nil {
		return err
	}
	if hash != target.hash {
		return fmt.Errorf("the key in secret %s/%s has hash %s, %s %q has identity %s",
			secret.Namespace, secret.Name, hash, o.Resource, o.Name, target.hash)
	}

	inception, err := identity.LegacyInception(key)
	if err != nil {
		return err
	}
	seal, err := identity.CertificationSeal(hash, inception)
	if err != nil {
		return err
	}
	// A holder that stores another inception event took it from somewhere else:
	// certifying the derived one would invalidate what it serves now.
	if stored := identity.EventsFromAPI(target.status.Log); len(stored) > 0 {
		digest, err := identity.Digest(stored[0])
		if err != nil {
			return err
		}
		if digest != seal.Digest {
			return fmt.Errorf("%s %q stores a log that does not start with the inception event of its key", o.Resource, o.Name)
		}
	}

	position, err := o.seal(seal)
	if err != nil {
		return err
	}
	return o.distribute("the certification of identity "+hash, position)
}
