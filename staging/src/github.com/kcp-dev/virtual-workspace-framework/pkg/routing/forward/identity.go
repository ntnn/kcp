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
	"fmt"
	"net/http"
	"strings"

	authenticationv1 "k8s.io/api/authentication/v1"
	"k8s.io/apiserver/pkg/authentication/user"

	"github.com/kcp-dev/virtual-workspace-framework/pkg/hops"
)

// Identity is how a backend learns who the caller is.
type Identity int

const (
	identityUnset Identity = iota
	// IdentityRequestHeader sets the user of the request in request headers,
	// which the backend trusts from the client certificate of the transport.
	// A request without a user is not forwarded.
	IdentityRequestHeader
	// IdentityImpersonate impersonates the user of the request,
	// which the backend allows to the identity of the transport.
	// A request without a user is not forwarded.
	IdentityImpersonate
)

func (identity Identity) validate() error {
	switch identity {
	case IdentityRequestHeader, IdentityImpersonate:
		return nil
	default:
		return fmt.Errorf("unknown identity %d", identity)
	}
}

const (
	requestHeaderPrefix = "X-Remote-"
	userHeader          = requestHeaderPrefix + "User"
	groupHeader         = requestHeaderPrefix + "Group"
	extraHeaderPrefix   = requestHeaderPrefix + "Extra-"

	impersonationPrefix = "Impersonate-"
)

// validateRequestHeaders defaults and canonicalizes the request header names
// and returns an error for one the forwarder sets for another purpose.
func (o *Options) validateRequestHeaders() error {
	if o.UserHeader == "" {
		o.UserHeader = userHeader
	}
	if o.GroupHeader == "" {
		o.GroupHeader = groupHeader
	}
	if o.ExtraHeaderPrefix == "" {
		o.ExtraHeaderPrefix = extraHeaderPrefix
	}

	for _, name := range []*string{&o.UserHeader, &o.GroupHeader, &o.ExtraHeaderPrefix} {
		*name = http.CanonicalHeaderKey(*name)
		// ensure this doesn't clash with other disallowed headers
		if anyPrefix([]string{impersonationPrefix}, *name) || prefixesAny(*name, []string{hops.Header}) {
			return fmt.Errorf("request header %q is not allowed", *name)
		}
	}
	return nil
}

func (o *Options) setRequestHeaders(header http.Header, u user.Info) {
	header.Set(o.UserHeader, u.GetName())
	for _, group := range u.GetGroups() {
		header.Add(o.GroupHeader, group)
	}
	for key, values := range u.GetExtra() {
		for _, value := range values {
			header.Add(o.ExtraHeaderPrefix+headerKeyEscape(key), value)
		}
	}
}

func setImpersonationHeaders(header http.Header, u user.Info) {
	header.Set(authenticationv1.ImpersonateUserHeader, u.GetName())
	if uid := u.GetUID(); uid != "" {
		header.Set(authenticationv1.ImpersonateUIDHeader, uid)
	}
	for _, group := range u.GetGroups() {
		header.Add(authenticationv1.ImpersonateGroupHeader, group)
	}
	for key, values := range u.GetExtra() {
		for _, value := range values {
			header.Add(authenticationv1.ImpersonateUserExtraHeaderPrefix+headerKeyEscape(key), value)
		}
	}
}

// headerKeyEscape %-encodes every byte of an extra key that is not legal
// in a header name, and '%' itself, so that the backend's url.PathUnescape restores the key.
//
// This and legalHeaderKeyByte are coal copies of k8s.io/client-go/transport's unexported versions.
// url.PathEscape leaves ':', '@' and '=', which the transport refuses in a header name.
func headerKeyEscape(key string) string {
	buf := strings.Builder{}
	for i := range len(key) {
		b := key[i]
		if !legalHeaderKeyByte(b) || b == '%' {
			fmt.Fprintf(&buf, "%%%02X", b)
			continue
		}
		buf.WriteByte(b)
	}
	return buf.String()
}

// legalHeaderKeyByte reports whether b is an RFC 7230 token character.
func legalHeaderKeyByte(b byte) bool {
	switch {
	case 'a' <= b && b <= 'z', 'A' <= b && b <= 'Z', '0' <= b && b <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", b) >= 0
}
