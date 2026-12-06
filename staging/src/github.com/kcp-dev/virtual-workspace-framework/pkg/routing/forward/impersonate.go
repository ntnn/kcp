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

	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/client-go/transport"
)

var errNoUser = errors.New("no user in context")

// impersonatingTransport impersonates the user of each request.
type impersonatingTransport struct {
	delegate http.RoundTripper
}

func (t impersonatingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	u, ok := request.UserFrom(req.Context())
	if !ok {
		return nil, errNoUser
	}
	impersonating := transport.NewImpersonatingRoundTripper(
		transport.ImpersonationConfig{
			UserName: u.GetName(),
			UID:      u.GetUID(),
			Groups:   u.GetGroups(),
			Extra:    u.GetExtra(),
		},
		t.delegate,
	)
	return impersonating.RoundTrip(req)
}

func (t impersonatingTransport) WrappedRoundTripper() http.RoundTripper {
	return t.delegate
}
