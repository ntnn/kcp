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
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"k8s.io/cli-runtime/pkg/genericclioptions"

	"github.com/kcp-dev/sdk/identity"
)

// privateKeyFileMode keeps a private key from other users of the machine.
const privateKeyFileMode = 0o600

// KeygenOptions are the options of the keygen command.
type KeygenOptions struct {
	genericclioptions.IOStreams

	// Out is the file the private key is written to.
	OutFile string
	// PublicOutFile is the file the public key is written to, for a platform key file.
	PublicOutFile string
}

// NewKeygenOptions returns the options of the keygen command.
func NewKeygenOptions(streams genericclioptions.IOStreams) *KeygenOptions {
	return &KeygenOptions{IOStreams: streams}
}

// BindFlags adds the flags of the command.
func (o *KeygenOptions) BindFlags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&o.OutFile, "out", o.OutFile, "File to write the private key to, as a PEM block of type PRIVATE KEY. It must not exist.")
	cmd.Flags().StringVar(&o.PublicOutFile, "public-out", o.PublicOutFile, "File to write the public key to, as a PEM block of type PUBLIC KEY. This is the form of a platform key file.")
}

// Validate checks the options.
func (o *KeygenOptions) Validate() error {
	if o.OutFile == "" {
		return errors.New("--out is required")
	}
	return nil
}

// Run generates a key pair. The private key never leaves the file it is written to.
func (o *KeygenOptions) Run() error {
	key, err := identity.GenerateMasterKey()
	if err != nil {
		return err
	}
	private, err := identity.EncodePrivateKeyPEM(key)
	if err != nil {
		return err
	}
	public := identity.PublicKey(key)

	// O_EXCL: an existing key is never overwritten.
	file, err := os.OpenFile(o.OutFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, privateKeyFileMode)
	if err != nil {
		return fmt.Errorf("writing private key: %w", err)
	}
	if _, err := file.Write(private); err != nil {
		_ = file.Close()
		return fmt.Errorf("writing private key: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("writing private key: %w", err)
	}

	if o.PublicOutFile != "" {
		encoded, err := identity.EncodePublicKeyPEM(public)
		if err != nil {
			return err
		}
		if err := os.WriteFile(o.PublicOutFile, encoded, 0o644); err != nil {
			return fmt.Errorf("writing public key: %w", err)
		}
	}

	fmt.Fprintf(o.Out, "Private key:   %s\n", o.OutFile)
	fmt.Fprintf(o.Out, "Public key:    %s\n", encodeKey(public))
	fmt.Fprintf(o.Out, "Identity hash: %s\n", identity.NativeHash(public))
	fmt.Fprintln(o.Out, "As a master key: set the public key as spec.identity.masterKey of a new holder; its identity has the hash above.")
	return nil
}
