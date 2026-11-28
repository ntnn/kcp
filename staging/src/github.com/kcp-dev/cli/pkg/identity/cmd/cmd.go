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

package cmd

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"k8s.io/cli-runtime/pkg/genericclioptions"

	"github.com/kcp-dev/cli/pkg/identity/plugin"
)

var identityExample = `
# Generate a master key that is kept outside of kcp. Its public key goes into spec.identity.masterKey of a new APIExport.
%[1]s identity keygen --out master.pem

# Sign for an APIExport whose master key is kept outside of kcp: it may serve, and so may the named holder.
%[1]s identity sign apiexport widgets --key master.pem --member root:org:other/widgets

# Move the identity of an APIExport to another master key.
%[1]s identity sign apiexport widgets --key master.pem --next-key next.pem

# Hand the identity over to an APIExport in another workspace that offers a key of its own.
%[1]s identity successor apiexport widgets --successor root:org:other:widgets

# Show the state of the identity of an APIExport, verified from its signatures.
%[1]s identity show apiexport widgets

# Instance admin: generate a platform key. The public key goes into the file given to --identity-platform-keys-file.
%[1]s identity keygen --out platform.pem --public-out platform.pub.pem

# Instance admin: certify the anchor of an identity that existed before signed identities.
%[1]s identity certify apiexport widgets --platform-key platform.pem

# Instance admin: start a forked or taken over identity again below the key the APIExport offers.
%[1]s identity recover apiexport widgets --platform-key platform.pem --offered-key
`

// holderCommand is a command that works on one holder of an identity.
type holderCommand interface {
	Complete(args []string) error
	Validate() error
	Run(ctx context.Context) error
	BindFlags(cmd *cobra.Command)
}

// New returns a cobra.Command for the signed API identities of APIExports and ClusterCachedResources.
func New(streams genericclioptions.IOStreams) *cobra.Command {
	cliName := "kubectl"
	if pflag.CommandLine.Name() == "kubectl-kcp" {
		cliName = "kubectl kcp"
	}

	identityCmd := &cobra.Command{
		Use:              "identity",
		Short:            "Operations on the signed API identity of an APIExport or a ClusterCachedResource",
		SilenceUsage:     true,
		Example:          fmt.Sprintf(identityExample, cliName),
		TraverseChildren: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return cmd.Help()
		},
	}

	keygenOpts := plugin.NewKeygenOptions(streams)
	keygenCmd := &cobra.Command{
		Use:          "keygen --out <file>",
		Short:        "Generate a master key or a platform key",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := keygenOpts.Validate(); err != nil {
				return err
			}
			return keygenOpts.Run()
		},
	}
	keygenOpts.BindFlags(keygenCmd)
	identityCmd.AddCommand(keygenCmd)

	for _, sub := range []struct {
		use, short string
		options    holderCommand
	}{
		{
			use:     "sign <apiexport|clustercachedresource> <name> --key <file>",
			short:   "Sign which holders may serve an identity whose master key is kept outside of kcp",
			options: plugin.NewSignOptions(streams),
		},
		{
			use:     "successor <apiexport|clustercachedresource> <name> --successor <workspace:name>",
			short:   "Hand an identity over to a holder that offers a master key of its own",
			options: plugin.NewSuccessorOptions(streams),
		},
		{
			use:     "show <apiexport|clustercachedresource> <name>",
			short:   "Show the state of the identity of a holder, verified from its signatures",
			options: plugin.NewShowOptions(streams),
		},
		{
			use:     "certify <apiexport|clustercachedresource> <name> --platform-key <file>",
			short:   "Certify the anchor of an identity that existed before signed identities, as instance admin",
			options: plugin.NewCertifyOptions(streams),
		},
		{
			use:     "recover <apiexport|clustercachedresource> <name> --platform-key <file>",
			short:   "Start an identity again below another master key, as instance admin",
			options: plugin.NewRecoverOptions(streams),
		},
	} {
		subCmd := &cobra.Command{
			Use:          sub.use,
			Short:        sub.short,
			SilenceUsage: true,
			RunE: func(cmd *cobra.Command, args []string) error {
				if err := sub.options.Complete(args); err != nil {
					return err
				}
				if err := sub.options.Validate(); err != nil {
					return err
				}
				return sub.options.Run(cmd.Context())
			},
		}
		sub.options.BindFlags(subCmd)
		identityCmd.AddCommand(subCmd)
	}

	return identityCmd
}
