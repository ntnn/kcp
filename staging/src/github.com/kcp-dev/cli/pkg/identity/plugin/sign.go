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
	"crypto/ed25519"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"k8s.io/cli-runtime/pkg/genericclioptions"

	"github.com/kcp-dev/sdk/identity"
)

// SignOptions are the options of the sign command.
type SignOptions struct {
	holderOptions

	// KeyFile holds the current master key of the identity.
	KeyFile string
	// Members are the holders the statement names.
	Members []string
	// Generation of the statement, zero for the one after the generation the holder publishes.
	Generation int64
	// NextKeyFile holds the master key the identity moves to.
	NextKeyFile string
}

// NewSignOptions returns the options of the sign command.
func NewSignOptions(streams genericclioptions.IOStreams) *SignOptions {
	return &SignOptions{holderOptions: newHolderOptions(streams)}
}

// BindFlags adds the flags of the command.
func (o *SignOptions) BindFlags(cmd *cobra.Command) {
	o.Options.BindFlags(cmd)
	o.bindPrintFlag(cmd)
	o.bindPlatformKeysFlag(cmd)
	cmd.Flags().StringVar(&o.KeyFile, "key", o.KeyFile, "File with the current master key of the identity, as written by keygen.")
	cmd.Flags().StringArrayVar(&o.Members, "member", o.Members, "Holder that may serve the identity without the master key, as [resource.group/]cluster/name. "+
		"cluster is the name of a logical cluster or the path of a workspace. Can be given several times. The statement names exactly these holders.")
	cmd.Flags().Int64Var(&o.Generation, "generation", o.Generation, "Generation of the statement. Defaults to the one after the generation the holder publishes.")
	cmd.Flags().StringVar(&o.NextKeyFile, "next-key", o.NextKeyFile, "File with the master key the identity moves to. The statement is a transition to it.")
}

// Validate checks the options.
func (o *SignOptions) Validate() error {
	if o.KeyFile == "" {
		return errors.New("--key is required")
	}
	if o.Generation < 0 {
		return errors.New("--generation must not be negative")
	}
	return o.Options.Validate()
}

// Run signs a statement with a master key that is kept outside of kcp,
// and the proof that the holder has the master key.
func (o *SignOptions) Run(ctx context.Context) error {
	key, err := readPrivateKey(o.KeyFile)
	if err != nil {
		return err
	}
	var next ed25519.PrivateKey
	if o.NextKeyFile != "" {
		if next, err = readPrivateKey(o.NextKeyFile); err != nil {
			return err
		}
	}

	h, err := o.holder(ctx)
	if err != nil {
		return err
	}
	if h.identityHash == "" {
		return fmt.Errorf("%s %s has no identity hash yet", h.kind.resource, h.name)
	}
	state, err := o.state(h)
	generation, err := signingGeneration(h, state, err, key, o.Generation)
	if err != nil {
		return err
	}
	members, err := parseReferences(ctx, o.Members, h.kind, resolveClusterWith(o.kcpClusterClient))
	if err != nil {
		return err
	}

	statement := identity.Statement{
		Version:      identity.FormatVersion,
		Algorithm:    identity.Algorithm,
		IdentityHash: h.identityHash,
		Generation:   generation,
		MasterKey:    identity.PublicKey(key),
		Members:      members,
	}
	// After a transition the holder proves that it has the next key.
	proofKey := key
	if next != nil {
		statement.NextMasterKey = identity.PublicKey(next)
		if statement.NextMasterProof, err = identity.SignNextMaster(next, h.identityHash, generation); err != nil {
			return err
		}
		proofKey = next
	}
	signed, err := identity.SignStatement(key, statement)
	if err != nil {
		return err
	}
	proof, err := identity.SignPossession(proofKey, h.identityHash, h.reference())
	if err != nil {
		return err
	}

	if err := o.apply(ctx, map[string]any{
		"statement":       identity.StatementToAPI(signed),
		"possessionProof": identity.PossessionProofToAPI(proof),
	}); err != nil {
		return err
	}
	if !o.Print {
		fmt.Fprintf(o.Out, "Signed generation %d of identity %s with %d named holder(s) on %s %s.\n", generation, h.identityHash, len(members), h.kind.resource, h.name)
	}
	return nil
}

// signingGeneration checks that the key may sign for the identity of the holder
// and returns the generation of the next statement. wanted is used when it is not zero.
// state and err are the verified state of the identity and why it could not be verified.
func signingGeneration(h *holder, state identity.State, err error, key ed25519.PrivateKey, wanted int64) (int64, error) {
	public := identity.PublicKey(key)

	switch {
	case errors.Is(err, errNoState), err == nil && !state.Valid():
		// Nothing verifiable is published yet, or only a contradiction:
		// the key must be the one the hash of a native identity is the digest of.
		if identity.NativeHash(public) != h.identityHash {
			return 0, fmt.Errorf("the key in --key is not the master key identity %s starts from", h.identityHash)
		}
		if wanted == 0 {
			return 0, errors.New("the holder publishes no valid state of its identity: give --generation")
		}
		return wanted, nil
	case err != nil:
		return 0, fmt.Errorf("what %s %s publishes about its identity does not verify: %w", h.kind.resource, h.name, err)
	}

	if !public.Equal(state.MasterKey) {
		return 0, fmt.Errorf("the key in --key is not the current master key of identity %s", h.identityHash)
	}
	if state.Generation == identity.MaxGeneration {
		return 0, fmt.Errorf("identity %s is at the highest generation there is: only a recovery starts it again", h.identityHash)
	}
	if wanted == 0 {
		return state.Generation + 1, nil
	}
	if wanted <= state.Generation {
		return 0, fmt.Errorf("--generation %d is not above the generation %d the holder publishes", wanted, state.Generation)
	}
	return wanted, nil
}
