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

package clustercachedresourceendpointslice

import (
	"errors"
	"fmt"

	"github.com/kcp-dev/logicalcluster/v3"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/pkg/identity/holders"
)

// acceptIdentityFunc returns the pin an endpoint slice keeps for the identity of the ClusterCachedResource.
// current is the pin the slice has, nil when it has none.
// identity.ErrNotMember and identity.ErrNeedsStatements mean the ClusterCachedResource may not serve its identity,
// identity.ErrPinned that the state of the identity does not extend current.
type acceptIdentityFunc func(resource *cachev1alpha1.ClusterCachedResource, current *identityv1alpha1.Pin) (*identityv1alpha1.Pin, error)

// acceptIdentityWith returns an acceptIdentityFunc that decides by signature.
func acceptIdentityWith(identityServing *identity.Serving) acceptIdentityFunc {
	return func(resource *cachev1alpha1.ClusterCachedResource, current *identityv1alpha1.Pin) (*identityv1alpha1.Pin, error) {
		if err := identityServing.Check(holders.ClusterCachedResource{ClusterCachedResource: resource}); err != nil {
			return nil, err
		}
		var pin *identity.Pin
		if current != nil {
			pin = new(identity.PinFromAPI(*current))
		}
		next, err := identityServing.Pin(resource.Status.IdentityHash, pin)
		if err != nil || next == nil {
			return nil, err
		}
		return new(identity.PinToAPI(*next)), nil
	}
}

// reconcileIdentity pins the identity of the ClusterCachedResource in the status of the endpoint slice.
// It returns false when the endpoint slice may not serve the ClusterCachedResource;
// the endpoints are dropped and ClusterCachedResourceValid says why.
func (c *controller) reconcileIdentity(endpoints *cachev1alpha1.ClusterCachedResourceEndpointSlice, resource *cachev1alpha1.ClusterCachedResource, path logicalcluster.Path) (bool, error) {
	refuse := func(reason string, err error) {
		endpoints.Status.ClusterCachedResourceEndpoints = nil
		conditions.MarkFalse(
			endpoints,
			cachev1alpha1.ClusterCachedResourceValid,
			reason,
			conditionsv1alpha1.ConditionSeverityWarning,
			"Identity of ClusterCachedResource %s|%s is not served: %v",
			path,
			resource.Name,
			err,
		)
	}

	identityHash := resource.Status.IdentityHash
	if identityHash == "" {
		// Reconciled again when the ClusterCachedResource gets its identity.
		refuse(identityv1alpha1.IdentityNotServedReason, errors.New("it has no identity yet"))
		return false, nil
	}
	if accepted := endpoints.Status.IdentityHash; accepted != "" && accepted != identityHash {
		// Only a new endpoint slice accepts another identity.
		refuse(identityv1alpha1.IdentityPinMismatchReason, fmt.Errorf("this endpoint slice accepted identity %q, the ClusterCachedResource has identity %q", accepted, identityHash))
		return false, nil
	}

	pin, err := c.acceptIdentity(resource, endpoints.Status.IdentityPin)
	switch {
	case err == nil:
	case errors.Is(err, identity.ErrPinned):
		refuse(identityv1alpha1.IdentityPinMismatchReason, err)
		return false, nil
	case errors.Is(err, identity.ErrNotMember), errors.Is(err, identity.ErrNeedsStatements):
		// Reconciled again when a holder of the identity changes.
		refuse(identityv1alpha1.IdentityNotServedReason, err)
		return false, nil
	default:
		refuse(identityv1alpha1.IdentityNotServedReason, err)
		return false, err
	}

	endpoints.Status.IdentityHash = identityHash
	endpoints.Status.IdentityPin = pin
	return true, nil
}
