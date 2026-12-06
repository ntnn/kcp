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

package forward

import (
	"errors"
	"net/http"

	utilnet "k8s.io/apimachinery/pkg/util/net"
)

// verifiesBackend rejects a transport that skips verification of the backend's certificate.
// A transport behind a wrapper that does not expose it cannot be checked and passes.
func verifiesBackend(rt http.RoundTripper) error {
	for {
		switch t := rt.(type) {
		case *http.Transport:
			// Clone synchronizes with a transport already in use, a plain read does not.
			tlsConfig := t.Clone().TLSClientConfig
			if tlsConfig != nil && tlsConfig.InsecureSkipVerify {
				return errors.New("the transport must verify the backend certificate")
			}
			return nil
		case utilnet.RoundTripperWrapper:
			rt = t.WrappedRoundTripper()
		default:
			return nil
		}
	}
}
