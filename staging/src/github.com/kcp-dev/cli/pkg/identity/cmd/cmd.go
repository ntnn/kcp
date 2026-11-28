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

// Package cmd wires the commands for the identities of APIExports and ClusterCachedResources.
package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"k8s.io/cli-runtime/pkg/genericclioptions"

	"github.com/kcp-dev/cli/pkg/identity/plugin"
)

var identityExample = `
# Show the identity of an APIExport and verify the log it stores.
%[1]s identity get cert-manager

# The same for a ClusterCachedResource, with recoveries and certifications applied.
%[1]s identity get widgets --resource=clustercachedresources --platform-log-file=platform-log.json

# Hand the identity of an APIExport over to the APIExport of the same name in another workspace.
%[1]s identity handover cert-manager --successor-workspace=root:org:new-home

# Instance admin: create the platform log.
%[1]s identity platform init --platform-log-file=platform-log.json --platform-key-file=platform.key

# Instance admin: give the authority over a forked or locked identity to an APIExport.
%[1]s identity recover cert-manager --platform-log-file=platform-log.json --platform-key-file=platform.key

# Instance admin: the same for an APIExport that never was a member, with the log another object stores.
%[1]s identity recover cert-manager --log-workspace=root:org:other --platform-log-file=platform-log.json --platform-key-file=platform.key

# Instance admin: tie the hash of a legacy identity to its log.
%[1]s identity certify cert-manager --platform-log-file=platform-log.json --platform-key-file=platform.key
`

// New returns a cobra.Command for the identities of APIExports and ClusterCachedResources.
func New(streams genericclioptions.IOStreams) *cobra.Command {
	cliName := "kubectl"
	if pflag.CommandLine.Name() == "kubectl-kcp" {
		cliName = "kubectl kcp"
	}

	identityCmd := &cobra.Command{
		Use:              "identity",
		Short:            "Operations on the identities of APIExports and ClusterCachedResources",
		SilenceUsage:     true,
		Example:          fmt.Sprintf(identityExample, cliName),
		TraverseChildren: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return cmd.Help()
		},
	}

	getOpts := plugin.NewGetOptions(streams)
	getCmd := &cobra.Command{
		Use:          "get <name>",
		Short:        "Show the identity of an object and verify the log it stores",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := getOpts.Complete(args); err != nil {
				return err
			}
			if err := getOpts.Validate(); err != nil {
				return err
			}
			return getOpts.Run(cmd.Context())
		},
	}
	getOpts.BindFlags(getCmd)
	identityCmd.AddCommand(getCmd)

	handoverOpts := plugin.NewHandoverOptions(streams)
	handoverCmd := &cobra.Command{
		Use:          "handover <name>",
		Short:        "Hand the authority over an identity to a member in another workspace",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := handoverOpts.Complete(args); err != nil {
				return err
			}
			if err := handoverOpts.Validate(); err != nil {
				return err
			}
			return handoverOpts.Run(cmd.Context())
		},
	}
	handoverOpts.BindFlags(handoverCmd)
	identityCmd.AddCommand(handoverCmd)

	recoverOpts := plugin.NewSealOptions(streams)
	recoverCmd := &cobra.Command{
		Use:          "recover <name>",
		Short:        "Give the authority over an identity to an object and seal that in the platform log",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := recoverOpts.Complete(args); err != nil {
				return err
			}
			if err := recoverOpts.Validate(); err != nil {
				return err
			}
			return recoverOpts.Recover(cmd.Context())
		},
	}
	recoverOpts.BindRecoverFlags(recoverCmd)
	identityCmd.AddCommand(recoverCmd)

	certifyOpts := plugin.NewSealOptions(streams)
	certifyCmd := &cobra.Command{
		Use:          "certify <name>",
		Short:        "Tie the hash of a legacy identity to its log in the platform log",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := certifyOpts.Complete(args); err != nil {
				return err
			}
			if err := certifyOpts.Validate(); err != nil {
				return err
			}
			return certifyOpts.Certify(cmd.Context())
		},
	}
	certifyOpts.BindFlags(certifyCmd)
	identityCmd.AddCommand(certifyCmd)

	platformCmd := &cobra.Command{
		Use:              "platform",
		Short:            "Operations on the platform log of the instance",
		SilenceUsage:     true,
		TraverseChildren: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return cmd.Help()
		},
	}
	initOpts := plugin.NewPlatformInitOptions(streams)
	initCmd := &cobra.Command{
		Use:          "init",
		Short:        "Create the platform log and its key",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := initOpts.Validate(); err != nil {
				return err
			}
			return initOpts.Run()
		},
	}
	initOpts.BindFlags(initCmd)
	platformCmd.AddCommand(initCmd)
	identityCmd.AddCommand(platformCmd)

	return identityCmd
}
