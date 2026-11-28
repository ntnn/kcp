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

// RecoverOptions are the options of the recover command.
type RecoverOptions struct {
	holderOptions

	// PlatformKeyFile holds a platform private key of the instance.
	PlatformKeyFile string
	// MasterKey is the public key the identity starts again from, in base64.
	MasterKey string
	// MasterKeyFile holds that public key as PEM.
	MasterKeyFile string
	// OfferedKey takes the key the holder offers in status.identity.keyOffer.
	OfferedKey bool
	// Members are the holders the recovery names.
	Members []string
	// Counter of the recovery, zero for the one after the recovery the holder publishes.
	Counter int64
}

// NewRecoverOptions returns the options of the recover command.
func NewRecoverOptions(streams genericclioptions.IOStreams) *RecoverOptions {
	return &RecoverOptions{holderOptions: newHolderOptions(streams)}
}

// BindFlags adds the flags of the command.
func (o *RecoverOptions) BindFlags(cmd *cobra.Command) {
	o.Options.BindFlags(cmd)
	o.bindPrintFlag(cmd)
	o.bindPlatformKeysFlag(cmd)
	cmd.Flags().StringVar(&o.PlatformKeyFile, "platform-key", o.PlatformKeyFile, "File with a platform private key of the instance, as written by keygen.")
	cmd.Flags().StringVar(&o.MasterKey, "master-key", o.MasterKey, "Public key the identity starts again from, in base64. It must be a key that was never a master key of the identity.")
	cmd.Flags().StringVar(&o.MasterKeyFile, "master-key-file", o.MasterKeyFile, "File with the public key the identity starts again from, as a PEM block of type PUBLIC KEY.")
	cmd.Flags().BoolVar(&o.OfferedKey, "offered-key", o.OfferedKey, "Start again from the key the holder offers in status.identity.keyOffer. "+
		"The holder generates it when annotated with identity.kcp.io/new-master-key=true.")
	cmd.Flags().StringArrayVar(&o.Members, "member", o.Members, "Holder that may serve the recovered identity without the master key, as [resource.group/]cluster/name. Can be given several times.")
	cmd.Flags().Int64Var(&o.Counter, "counter", o.Counter, "Counter of the recovery. Defaults to the one after the recovery the holder publishes.")
}

// Validate checks the options.
func (o *RecoverOptions) Validate() error {
	if o.PlatformKeyFile == "" {
		return errors.New("--platform-key is required")
	}
	sources := 0
	for _, set := range []bool{o.MasterKey != "", o.MasterKeyFile != "", o.OfferedKey} {
		if set {
			sources++
		}
	}
	if sources != 1 {
		return errors.New("exactly one of --master-key, --master-key-file and --offered-key is required")
	}
	if o.Counter < 0 {
		return errors.New("--counter must not be negative")
	}
	return o.Options.Validate()
}

// Run signs a recovery: the identity starts again below another master key.
// This is a takeover of the identity by the platform. The identity hash stays.
func (o *RecoverOptions) Run(ctx context.Context) error {
	platformKey, err := readPrivateKey(o.PlatformKeyFile)
	if err != nil {
		return err
	}
	if err := o.checkPlatformKey(platformKey); err != nil {
		return err
	}
	h, err := o.holder(ctx)
	if err != nil {
		return err
	}
	if h.identityHash == "" {
		return fmt.Errorf("%s %s has no identity hash yet", h.kind.resource, h.name)
	}
	masterKey, err := o.masterKey(h)
	if err != nil {
		return err
	}
	if err := neverMasterKey(h, masterKey); err != nil {
		return err
	}
	members, err := parseReferences(ctx, o.Members, h.kind, resolveClusterWith(o.kcpClusterClient))
	if err != nil {
		return err
	}

	counter := o.Counter
	if counter == 0 {
		counter = 1
		if h.status != nil && h.status.Recovery != nil {
			if h.status.Recovery.Counter == identity.MaxGeneration {
				return fmt.Errorf("identity %s has a recovery with the highest counter there is: it cannot be recovered again", h.identityHash)
			}
			counter = h.status.Recovery.Counter + 1
		}
	}

	recovery, err := identity.SignRecovery(platformKey, h.identityHash, counter, masterKey, members)
	if err != nil {
		return err
	}
	if err := o.apply(ctx, map[string]any{
		"recovery": identity.RecoveryToAPI(recovery),
	}); err != nil {
		return err
	}
	if !o.Print {
		fmt.Fprintf(o.Out, "Signed recovery %d of identity %s to master key %s with %d named holder(s) on %s %s.\n",
			counter, h.identityHash, encodeKey(masterKey), len(members), h.kind.resource, h.name)
		fmt.Fprintln(o.Out, platformKeyNote)
	}
	return nil
}

// masterKey returns the public key the identity starts again from.
func (o *RecoverOptions) masterKey(h *holder) (ed25519.PublicKey, error) {
	switch {
	case o.MasterKey != "":
		return decodePublicKey(o.MasterKey)
	case o.MasterKeyFile != "":
		return readPublicKey(o.MasterKeyFile)
	}
	if h.status == nil || h.status.KeyOffer == nil {
		return nil, fmt.Errorf("%s %s offers no master key: annotate it with identity.kcp.io/new-master-key=true and wait for status.identity.keyOffer", h.kind.resource, h.name)
	}
	key := ed25519.PublicKey(h.status.KeyOffer.MasterKey)
	if len(key) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("the key %s %s offers has %d bytes, expected %d", h.kind.resource, h.name, len(key), ed25519.PublicKeySize)
	}
	return key, nil
}

// neverMasterKey refuses a key the holder publishes as a former or current master key of the identity.
// Whoever has such a key could sign below the recovery with statements made before it.
func neverMasterKey(h *holder, key ed25519.PublicKey) error {
	if h.status == nil {
		return nil
	}
	used := []ed25519.PublicKey{h.status.Anchor}
	for _, statement := range h.status.Chain {
		used = append(used, statement.MasterKey, statement.NextMasterKey)
	}
	for _, statement := range h.status.Evidence {
		used = append(used, statement.MasterKey, statement.NextMasterKey)
	}
	if h.status.Current != nil {
		used = append(used, h.status.Current.MasterKey)
	}
	for _, former := range used {
		if key.Equal(former) {
			return fmt.Errorf("key %s was a master key of identity %s before: recover to a key that never was", encodeKey(key), h.identityHash)
		}
	}
	return nil
}
