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

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/cli-runtime/pkg/genericclioptions"

	"github.com/kcp-dev/sdk/identity"
)

// CertifyOptions are the options of the certify command.
type CertifyOptions struct {
	holderOptions

	// PlatformKeyFile holds a platform private key of the instance.
	PlatformKeyFile string
}

// NewCertifyOptions returns the options of the certify command.
func NewCertifyOptions(streams genericclioptions.IOStreams) *CertifyOptions {
	return &CertifyOptions{holderOptions: newHolderOptions(streams)}
}

// BindFlags adds the flags of the command.
func (o *CertifyOptions) BindFlags(cmd *cobra.Command) {
	o.Options.BindFlags(cmd)
	o.bindPrintFlag(cmd)
	o.bindPlatformKeysFlag(cmd)
	cmd.Flags().StringVar(&o.PlatformKeyFile, "platform-key", o.PlatformKeyFile, "File with a platform private key of the instance, as written by keygen.")
}

// Validate checks the options.
func (o *CertifyOptions) Validate() error {
	if o.PlatformKeyFile == "" {
		return errors.New("--platform-key is required")
	}
	return o.Options.Validate()
}

// Run certifies the anchor of an identity that predates signed identities.
// The anchor is derived here from the identity secret of the holder;
// the anchor the holder publishes is only compared with it.
func (o *CertifyOptions) Run(ctx context.Context) error {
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
	anchor, err := o.legacyAnchor(ctx, h)
	if err != nil {
		return err
	}

	certification, err := identity.SignCertification(platformKey, h.identityHash, anchor)
	if err != nil {
		return err
	}
	if err := o.apply(ctx, map[string]any{
		"certification": identity.CertificationToAPI(certification),
	}); err != nil {
		return err
	}
	if !o.Print {
		fmt.Fprintf(o.Out, "Signed a certification of anchor %s of identity %s on %s %s.\n", encodeKey(anchor), h.identityHash, h.kind.resource, h.name)
		fmt.Fprintln(o.Out, platformKeyNote)
	}
	return nil
}

// legacyAnchor derives the first master public key of the legacy identity of the holder from its secret.
func (o *CertifyOptions) legacyAnchor(ctx context.Context, h *holder) (ed25519.PublicKey, error) {
	if h.identityHash == "" {
		return nil, fmt.Errorf("%s %s has no identity hash yet", h.kind.resource, h.name)
	}
	if h.secretRef == nil || h.secretRef.Name == "" || h.secretRef.Namespace == "" {
		return nil, fmt.Errorf("%s %s has no identity secret: certify a holder that has the legacy key of the identity", h.kind.resource, h.name)
	}
	secret, err := o.kubeClusterClient.Cluster(o.path).CoreV1().Secrets(h.secretRef.Namespace).Get(ctx, h.secretRef.Name, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("reading identity secret %s/%s: %w", h.secretRef.Namespace, h.secretRef.Name, err)
	}
	secretHash, err := identity.IdentityHash(secret)
	if err != nil {
		return nil, fmt.Errorf("identity secret %s/%s holds no legacy key, only an identity that predates signed identities is certified: %w", secret.Namespace, secret.Name, err)
	}
	if secretHash != h.identityHash {
		return nil, fmt.Errorf("identity secret %s/%s is the key of identity %s, the holder has identity %s", secret.Namespace, secret.Name, secretHash, h.identityHash)
	}
	legacyKey, err := identity.LegacyMasterKey(secret)
	if err != nil {
		return nil, err
	}
	anchor := identity.PublicKey(legacyKey)
	if h.status != nil && len(h.status.Anchor) > 0 && !anchor.Equal(ed25519.PublicKey(h.status.Anchor)) {
		return nil, fmt.Errorf("%s %s publishes anchor %s, its secret gives %s: not certified", h.kind.resource, h.name, encodeKey(h.status.Anchor), encodeKey(anchor))
	}
	return anchor, nil
}
