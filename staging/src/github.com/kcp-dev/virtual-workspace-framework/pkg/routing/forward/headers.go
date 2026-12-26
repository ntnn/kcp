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
	"slices"
	"strings"

	"github.com/kcp-dev/virtual-workspace-framework/pkg/hops"
)

// SafeAllowedHeaders returns the request headers that can be considered safe and useful to forward.
// They may be used as a base for consumers of forward.
func SafeAllowedHeaders() []string {
	return []string{
		// Content negotiation - requested encoding, tables, partial object metadata.
		"Accept",
		"Accept-Encoding",

		// The encoding of the request body, and the kind of patch.
		"Content-Type",

		// Flow control, audit and metrics tell clients apart by it.
		"User-Agent",

		// Discovery and OpenAPI answer 304 for a document the client has cached.
		"If-None-Match",

		// The audit ID of the request, so every server on its way logs the same one.
		"Audit-Id",
		// The W3C trace context, so every server on its way reports to the same trace.
		"Traceparent",
		"Tracestate",
	}
}

// disallowedHeaders are headers and header prefixes the forwarder never accepts as AllowedHeaders or AllowedHeaderPrefixes.
var disallowedHeaders = []string{
	requestHeaderPrefix,
	hops.Header,
}

func anyPrefix(prefixes []string, s string) bool {
	return slices.IndexFunc(
		prefixes,
		func(prefix string) bool {
			return strings.HasPrefix(s, prefix)
		},
	) >= 0
}

func prefixesAny(prefix string, s []string) bool {
	return slices.IndexFunc(
		s,
		func(item string) bool {
			return strings.HasPrefix(item, prefix)
		},
	) >= 0
}

// validateAllowedHeaders canonicalizes and validates the allowed headers and prefixes.
func (o *Options) validateAllowedHeaders() error {
	// The impersonate headers must be forward-able by the front-proxy,
	// so a user can be authenticated and authorized by the front-proxy
	// and set on the request headers and allow that user to impersonate
	// another one.
	disHeaders := slices.Clone(disallowedHeaders)
	// On top of X-Remote-, which is disallowed regardless of what the backend reads.
	disHeaders = append(disHeaders,
		o.UserHeader,
		o.GroupHeader,
		o.ExtraHeaderPrefix,
	)
	if o.Identity != IdentityRequestHeader {
		disHeaders = append(disHeaders,
			impersonationPrefix,
		)
	}

	names := make([]string, 0, len(o.AllowedHeaders))
	for _, name := range o.AllowedHeaders {
		name = http.CanonicalHeaderKey(name)
		if anyPrefix(disHeaders, name) {
			return fmt.Errorf("header %q is not allowed", name)
		}
		names = append(names, name)
	}
	o.AllowedHeaders = names

	prefixes := make([]string, 0, len(o.AllowedHeaderPrefixes))
	for _, prefix := range o.AllowedHeaderPrefixes {
		prefix = http.CanonicalHeaderKey(prefix)
		if anyPrefix(disHeaders, prefix) || prefixesAny(prefix, disHeaders) {
			return fmt.Errorf("header prefix %q is not allowed", prefix)
		}
		prefixes = append(prefixes, prefix)
	}
	o.AllowedHeaderPrefixes = prefixes

	return nil
}

// allowedHeaders builds returns a new [http.Header] with the allowed headers copied over from src.
func (fwd *forwarder) allowedHeaders(src http.Header) http.Header {
	header := http.Header{}

	for _, name := range fwd.opts.AllowedHeaders {
		if values, ok := src[name]; ok {
			header[name] = values
		}
	}

	// Set by httputil.ReverseProxy after it removed what the client sent.
	for _, name := range []string{"Connection", "Upgrade", "Te"} {
		if values, ok := src[name]; ok {
			header[name] = values
		}
	}

	for name, values := range src {
		for _, prefix := range fwd.opts.AllowedHeaderPrefixes {
			if strings.HasPrefix(name, prefix) {
				header[name] = values
				break
			}
		}
	}

	return header
}
