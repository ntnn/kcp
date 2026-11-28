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
	"net/url"

	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"

	"k8s.io/cli-runtime/pkg/genericclioptions"
	"k8s.io/client-go/rest"

	"github.com/kcp-dev/cli/pkg/base"
	pluginhelpers "github.com/kcp-dev/cli/pkg/helpers"
	kcpkubernetesclientset "github.com/kcp-dev/client-go/kubernetes"
	"github.com/kcp-dev/logicalcluster/v3"
	kcpclientset "github.com/kcp-dev/sdk/client/clientset/versioned/cluster"
	"github.com/kcp-dev/sdk/identity"
)

// holderOptions are the options of a command that works on one holder of an identity in the current workspace.
type holderOptions struct {
	*base.Options

	// Print writes what the command would set in spec.identity to the output instead of the holder.
	Print bool
	// PlatformKeysFile is the platform key file of the instance.
	// Without it a certification or a recovery the holder publishes cannot be verified.
	PlatformKeysFile string

	kind *holderKind
	name string
	// path is the workspace of the holder.
	path logicalcluster.Path

	kcpClusterClient  kcpclientset.ClusterInterface
	kubeClusterClient kcpkubernetesclientset.ClusterInterface
}

func newHolderOptions(streams genericclioptions.IOStreams) holderOptions {
	return holderOptions{Options: base.NewOptions(streams)}
}

// bindPrintFlag adds the flag of commands that write to spec.identity.
func (o *holderOptions) bindPrintFlag(cmd *cobra.Command) {
	cmd.Flags().BoolVar(&o.Print, "print", o.Print, "Print the signed fields of spec.identity instead of writing them to the holder.")
}

// bindPlatformKeysFlag adds the flag of commands that verify what a holder publishes.
func (o *holderOptions) bindPlatformKeysFlag(cmd *cobra.Command) {
	cmd.Flags().StringVar(&o.PlatformKeysFile, "platform-keys-file", o.PlatformKeysFile, "File with the platform public keys of the instance. "+
		"Needed to verify an identity that has a certification or a recovery.")
}

// state returns the state of the identity as the holder publishes it, verified by this command.
func (o *holderOptions) state(h *holder) (identity.State, error) {
	platformKeys, err := identity.LoadPlatformKeys(o.PlatformKeysFile)
	if err != nil {
		return identity.State{}, err
	}
	state, err := verifiedState(h, platformKeys)
	if err != nil && o.PlatformKeysFile == "" && h.status != nil && (h.status.Certification != nil || h.status.Recovery != nil) {
		return identity.State{}, fmt.Errorf("%w (the identity has a certification or a recovery: give --platform-keys-file to verify it)", err)
	}
	return state, err
}

// checkPlatformKey refuses a key that is not in the platform key file given with --platform-keys-file.
// Without the flag nothing is checked here: kcp refuses what a key outside of its file signed.
func (o *holderOptions) checkPlatformKey(key ed25519.PrivateKey) error {
	if o.PlatformKeysFile == "" {
		return nil
	}
	platformKeys, err := identity.LoadPlatformKeys(o.PlatformKeysFile)
	if err != nil {
		return err
	}
	public := identity.PublicKey(key)
	for _, platformKey := range platformKeys {
		if public.Equal(platformKey) {
			return nil
		}
	}
	return fmt.Errorf("the key in --platform-key is not in %s", o.PlatformKeysFile)
}

// Complete reads the kind and the name of the holder from the arguments and connects to its workspace.
func (o *holderOptions) Complete(args []string) error {
	if len(args) != 2 {
		return errors.New("expected the kind and the name of a holder, for example: apiexport my-export")
	}
	kind, err := holderKindFor(args[0])
	if err != nil {
		return err
	}
	o.kind, o.name = kind, args[1]

	if err := o.Options.Complete(); err != nil {
		return err
	}
	cfg, err := o.ClientConfig.ClientConfig()
	if err != nil {
		return err
	}
	_, path, err := pluginhelpers.ParseClusterURL(cfg.Host)
	if err != nil {
		return fmt.Errorf("current URL %q does not point to a workspace", cfg.Host)
	}
	o.path = path

	// Tests set the clients.
	if o.kcpClusterClient != nil {
		return nil
	}
	clusterConfig := rest.CopyConfig(cfg)
	u, err := url.Parse(cfg.Host)
	if err != nil {
		return err
	}
	u.Path = ""
	clusterConfig.Host = u.String()
	clusterConfig.UserAgent = rest.DefaultKubernetesUserAgent()
	if o.kcpClusterClient, err = kcpclientset.NewForConfig(clusterConfig); err != nil {
		return fmt.Errorf("creating kcp client: %w", err)
	}
	if o.kubeClusterClient, err = kcpkubernetesclientset.NewForConfig(clusterConfig); err != nil {
		return fmt.Errorf("creating kube client: %w", err)
	}
	return nil
}

// holder reads the holder the command works on.
func (o *holderOptions) holder(ctx context.Context) (*holder, error) {
	return getHolder(ctx, o.kcpClusterClient, o.kind, o.path, o.name)
}

// apply writes the fields to spec.identity of the holder, or prints them with --print.
func (o *holderOptions) apply(ctx context.Context, fields map[string]any) error {
	if o.Print {
		encoded, err := yaml.Marshal(map[string]any{"spec": map[string]any{"identity": fields}})
		if err != nil {
			return err
		}
		_, err = o.Out.Write(encoded)
		return err
	}

	patch, err := identityPatch(fields)
	if err != nil {
		return err
	}
	if err := o.kind.patch(ctx, o.kcpClusterClient, o.path, o.name, patch); err != nil {
		return fmt.Errorf("writing spec.identity of %s %s|%s: %w", o.kind.resource, o.path, o.name, err)
	}
	return nil
}

// platformKeyNote tells the instance admin how to see whether kcp took what a platform key signed.
const platformKeyNote = "kcp takes it when the key is a platform key of the instance; otherwise the IdentityIntentApplied condition of the holder says why not."
