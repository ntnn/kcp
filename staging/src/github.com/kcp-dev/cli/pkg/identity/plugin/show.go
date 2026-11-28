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
	"text/tabwriter"

	"github.com/spf13/cobra"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/cli-runtime/pkg/genericclioptions"

	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/identity"
)

// ShowOptions are the options of the show command.
type ShowOptions struct {
	holderOptions
}

// NewShowOptions returns the options of the show command.
func NewShowOptions(streams genericclioptions.IOStreams) *ShowOptions {
	return &ShowOptions{holderOptions: newHolderOptions(streams)}
}

// BindFlags adds the flags of the command.
func (o *ShowOptions) BindFlags(cmd *cobra.Command) {
	o.Options.BindFlags(cmd)
	o.bindPlatformKeysFlag(cmd)
}

// Run prints the state of the identity of a holder.
// The state is verified by this command from the signed parts the holder publishes.
// What the conditions of the holder say is printed next to it and marked as reported.
func (o *ShowOptions) Run(ctx context.Context) error {
	h, err := o.holder(ctx)
	if err != nil {
		return err
	}

	out := tabwriter.NewWriter(o.Out, 0, 4, 2, ' ', 0)
	defer out.Flush()

	fmt.Fprintf(out, "Holder:\t%s\n", formatReference(h.reference()))
	fmt.Fprintf(out, "Identity hash:\t%s\n", valueOr(h.identityHash, "<none>"))
	fmt.Fprintf(out, "Reported by kcp:\t%s\n", reported(h))

	state, err := o.state(h)
	switch {
	case errors.Is(err, errNoState):
		fmt.Fprintf(out, "Verified:\tno, %v\n", err)
		return nil
	case err != nil:
		fmt.Fprintf(out, "Verified:\tno, %v\n", err)
		return fmt.Errorf("what %s %s publishes about its identity does not verify: %w", h.kind.resource, h.name, err)
	}

	fmt.Fprintf(out, "Verified:\tyes, from the signatures in status.identity\n")
	fmt.Fprintf(out, "Anchor:\t%s (%s)\n", encodeKey(state.Anchor), anchorDescription(state))
	if state.Invalid != "" {
		fmt.Fprintf(out, "State:\tinvalid, %s: nobody may serve the identity\n", state.Invalid)
		fmt.Fprintf(out, "Evidence:\t%d statement(s)\n", len(state.Evidence))
		return nil
	}
	fmt.Fprintf(out, "State:\tvalid\n")
	fmt.Fprintf(out, "Master key:\t%s\n", encodeKey(state.MasterKey))
	fmt.Fprintf(out, "Transitions:\t%d\n", len(state.Chain))
	fmt.Fprintf(out, "Generation:\t%d\n", state.Generation)
	if state.Recovery != nil {
		fmt.Fprintf(out, "Recovery:\tcounter %d\n", state.Recovery.Counter)
	}
	fmt.Fprintf(out, "Named holders:\t%d\n", len(state.Members))
	for _, member := range state.Members {
		fmt.Fprintf(out, "\t%s\n", formatReference(member))
	}
	fmt.Fprintf(out, "This holder:\t%s\n", membership(h, state))
	if h.status.KeyOffer != nil {
		fmt.Fprintf(out, "Offers key:\t%s for generation %d\n", encodeKey(h.status.KeyOffer.MasterKey), h.status.KeyOffer.Generation)
	}
	return nil
}

// reported returns what the conditions of the holder say about its identity.
func reported(h *holder) string {
	for _, condition := range h.conditions {
		if condition.Type != identityv1alpha1.IdentityValid {
			continue
		}
		if condition.Status == corev1.ConditionTrue {
			return "IdentityValid=True"
		}
		return fmt.Sprintf("IdentityValid=%s, %s: %s", condition.Status, condition.Reason, condition.Message)
	}
	return "no IdentityValid condition"
}

// anchorDescription says why the anchor of the state is believed.
func anchorDescription(state identity.State) string {
	switch state.AnchorStatus {
	case identity.AnchorNative:
		return "the identity hash is its digest"
	case identity.AnchorCertified:
		return "certified by a platform key"
	case identity.AnchorRecovered:
		return "set by a platform recovery"
	case identity.AnchorUnverified:
		return "unverified: claimed by the holder, no platform key certified it"
	default:
		return string(state.AnchorStatus)
	}
}

// membership says whether and why the holder may serve the identity, judged from what it publishes alone.
func membership(h *holder, state identity.State) string {
	switch {
	case h.status.PossessionProof != nil && identity.VerifyPossession(state, h.reference(), identity.PossessionProofFromAPI(*h.status.PossessionProof)):
		return "member, it proves that it has the master key"
	case state.Names(h.reference()):
		return "member, named by the statement in force"
	default:
		return "no member by what it publishes itself; another holder may publish a newer statement that names it"
	}
}

func valueOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
