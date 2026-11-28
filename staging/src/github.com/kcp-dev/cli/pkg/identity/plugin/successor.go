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
	"strings"

	"github.com/spf13/cobra"

	"k8s.io/cli-runtime/pkg/genericclioptions"

	"github.com/kcp-dev/logicalcluster/v3"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/identity"
)

// SuccessorOptions are the options of the successor command.
type SuccessorOptions struct {
	holderOptions

	// Successor is the holder that takes the identity over, as [workspace:]name.
	Successor string
}

// NewSuccessorOptions returns the options of the successor command.
func NewSuccessorOptions(streams genericclioptions.IOStreams) *SuccessorOptions {
	return &SuccessorOptions{holderOptions: newHolderOptions(streams)}
}

// BindFlags adds the flags of the command.
func (o *SuccessorOptions) BindFlags(cmd *cobra.Command) {
	o.Options.BindFlags(cmd)
	o.bindPrintFlag(cmd)
	cmd.Flags().StringVar(&o.Successor, "successor", o.Successor, "Holder of the same kind that takes the identity over, as workspace-path:name, or name for a holder in the current workspace.")
}

// Validate checks the options.
func (o *SuccessorOptions) Validate() error {
	if o.Successor == "" {
		return errors.New("--successor is required")
	}
	return o.Options.Validate()
}

// Run names a successor on the holder that has the master key.
// The key the successor offers is read in the workspace of the successor,
// never from what the cache server replicates of it.
func (o *SuccessorOptions) Run(ctx context.Context) error {
	successorPath, successorName := o.path, o.Successor
	if i := strings.LastIndex(o.Successor, ":"); i >= 0 {
		successorPath, successorName = logicalcluster.NewPath(o.Successor[:i]), o.Successor[i+1:]
		if !successorPath.IsValid() || successorName == "" {
			return fmt.Errorf("--successor %q: expected workspace-path:name", o.Successor)
		}
	}

	h, err := o.holder(ctx)
	if err != nil {
		return err
	}
	successor, err := getHolder(ctx, o.kcpClusterClient, o.kind, successorPath, successorName)
	if err != nil {
		return err
	}
	if successor.reference() == h.reference() {
		return errors.New("a holder cannot be its own successor")
	}
	if successor.identityHash != h.identityHash || h.identityHash == "" {
		return fmt.Errorf("%s %s|%s holds identity %q, not identity %q", o.kind.resource, successorPath, successorName, successor.identityHash, h.identityHash)
	}
	if successor.status == nil || successor.status.KeyOffer == nil {
		return fmt.Errorf("%s %s|%s offers no master key: annotate it with %s=true and wait for status.identity.keyOffer",
			o.kind.resource, successorPath, successorName, identityv1alpha1.NewMasterKeyAnnotation)
	}

	if err := o.apply(ctx, map[string]any{
		"successor": identityv1alpha1.Successor{
			Reference: identity.ReferenceToAPI(successor.reference()),
			KeyOffer:  *successor.status.KeyOffer,
		},
	}); err != nil {
		return err
	}
	if !o.Print {
		fmt.Fprintf(o.Out, "Named %s as successor of %s %s for identity %s.\n", formatReference(successor.reference()), h.kind.resource, h.name, h.identityHash)
	}
	return nil
}
