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

package holder

import (
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/identity"
)

// NextPin returns the pin a consumer stores after it looked at the verified state of
// an identity, and whether the consumer accepts that state. A consumer that is
// refused keeps its pin.
//
// An identity without a log has no pin. A consumer that pinned a log does not go back
// to an identity without one.
func NextPin(pinned *identityv1alpha1.Pin, resolution identity.Resolution) (*identityv1alpha1.Pin, bool) {
	if resolution.Unlogged {
		return pinned, pinned == nil
	}
	if pinned != nil && !identity.Extends(identity.PinFromAPI(*pinned), resolution.State) {
		return pinned, false
	}
	pin := identity.PinToAPI(identity.PinOf(resolution.State))
	return &pin, true
}

// FollowPin returns the pin a consumer keeps for an identity whose holder it does not
// accept: the pin moves on with a log that extends it and stays otherwise. A consumer
// of a holder that was removed from its identity thereby refuses an older copy of the
// log, in which the holder is still a member.
func FollowPin(pinned *identityv1alpha1.Pin, resolution identity.Resolution) *identityv1alpha1.Pin {
	if pinned == nil {
		return nil
	}
	pin, accepted := NextPin(pinned, resolution)
	if !accepted {
		return pinned
	}
	return pin
}
