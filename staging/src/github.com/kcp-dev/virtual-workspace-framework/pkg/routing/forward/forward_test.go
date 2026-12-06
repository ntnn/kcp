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
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/endpoints/request"
)

// identityHeaderPrefixes select the headers a backend could take an identity from.
var identityHeaderPrefixes = []string{"X-Remote-", "X-Custom-", "Impersonate-", "Authorization"}

// spoofed is what a hostile client sends to claim an identity.
func spoofed() http.Header {
	return http.Header{
		"X-Remote-User":             {"admin"},
		"X-Remote-Group":            {"system:masters"},
		"X-Remote-Uid":              {"0"},
		"X-Remote-Extra-Scopes":     {"cluster:root"},
		"X-Custom-User":             {"admin"},
		"X-Custom-Group":            {"system:masters"},
		"X-Custom-Extra-Scopes":     {"cluster:root"},
		"Impersonate-User":          {"admin"},
		"Impersonate-Group":         {"system:masters"},
		"Impersonate-Uid":           {"0"},
		"Impersonate-Extra-Scopes":  {"cluster:root"},
		"Authorization":             {"Bearer caller-token"},
		"X-Unrelated":               {"kept"},
		"impersonate-extra-Lowered": {"cluster:root"},
		"x-remote-extra-lowered":    {"cluster:root"},
		"x-remote-user":             {"admin"},
	}
}

func alice() *user.DefaultInfo {
	return &user.DefaultInfo{
		Name:   "alice",
		UID:    "1234",
		Groups: []string{"dev", "ops"},
		Extra:  map[string][]string{"scopes": {"cluster:abc"}},
	}
}

// identityHeaders returns the headers of h a backend could take an identity from.
func identityHeaders(h http.Header) http.Header {
	selected := http.Header{}
	for key, values := range h {
		for _, prefix := range identityHeaderPrefixes {
			if strings.HasPrefix(strings.ToLower(key), strings.ToLower(prefix)) {
				selected[key] = values
			}
		}
	}
	return selected
}

func TestNew_outboundIdentity(t *testing.T) {
	t.Parallel()

	credentials := http.Header{
		"Authorization":             {"Bearer caller-token"},
		"Impersonate-User":          {"admin"},
		"Impersonate-Group":         {"system:masters"},
		"Impersonate-Uid":           {"0"},
		"Impersonate-Extra-Scopes":  {"cluster:root"},
		"Impersonate-Extra-Lowered": {"cluster:root"},
	}
	// with returns a copy of base extended by the headers of more.
	with := func(base http.Header, more http.Header) http.Header {
		merged := base.Clone()
		for key, values := range more {
			merged[key] = values
		}
		return merged
	}
	// Names the forwarder never manages stay whatever the client sent.
	customSpoofed := http.Header{
		"X-Custom-User":         {"admin"},
		"X-Custom-Group":        {"system:masters"},
		"X-Custom-Extra-Scopes": {"cluster:root"},
	}
	defaultSpoofed := http.Header{
		"X-Remote-User":          {"admin", "admin"},
		"X-Remote-Group":         {"system:masters"},
		"X-Remote-Extra-Scopes":  {"cluster:root"},
		"X-Remote-Extra-Lowered": {"cluster:root"},
	}

	cases := map[string]struct {
		opts     Options
		user     user.Info
		expected http.Header
	}{
		"request header, user": {
			opts: Options{Identity: IdentityRequestHeader},
			user: alice(),
			expected: with(customSpoofed, http.Header{
				"X-Remote-User":         {"alice"},
				"X-Remote-Group":        {"dev", "ops"},
				"X-Remote-Extra-Scopes": {"cluster:abc"},
			}),
		},
		"request header, no user": {
			opts:     Options{Identity: IdentityRequestHeader},
			expected: customSpoofed,
		},
		"request header, anonymous": {
			opts:     Options{Identity: IdentityRequestHeader},
			user:     &user.DefaultInfo{Name: user.Anonymous, Groups: []string{user.AllUnauthenticated}},
			expected: customSpoofed,
		},
		"request header, credentials passed": {
			opts: Options{Identity: IdentityRequestHeader, PassCredentials: true},
			user: alice(),
			expected: with(with(customSpoofed, credentials), http.Header{
				"X-Remote-User":         {"alice"},
				"X-Remote-Group":        {"dev", "ops"},
				"X-Remote-Extra-Scopes": {"cluster:abc"},
			}),
		},
		"request header, custom names": {
			opts: Options{
				Identity:          IdentityRequestHeader,
				UserHeader:        "X-Custom-User",
				GroupHeader:       "X-Custom-Group",
				ExtraHeaderPrefix: "X-Custom-Extra-",
			},
			user: alice(),
			expected: with(defaultSpoofed, http.Header{
				"X-Custom-User":         {"alice"},
				"X-Custom-Group":        {"dev", "ops"},
				"X-Custom-Extra-Scopes": {"cluster:abc"},
			}),
		},
		"none": {
			opts:     Options{Identity: IdentityNone},
			user:     alice(),
			expected: customSpoofed,
		},
		"none, credentials passed": {
			opts:     Options{Identity: IdentityNone, PassCredentials: true},
			user:     alice(),
			expected: with(customSpoofed, credentials),
		},
		"impersonate": {
			opts: Options{Identity: IdentityImpersonate},
			user: alice(),
			expected: with(customSpoofed, http.Header{
				"Impersonate-User":         {"alice"},
				"Impersonate-Uid":          {"1234"},
				"Impersonate-Group":        {"dev", "ops"},
				"Impersonate-Extra-Scopes": {"cluster:abc"},
			}),
		},
		"impersonate, anonymous": {
			opts: Options{Identity: IdentityImpersonate},
			user: &user.DefaultInfo{Name: user.Anonymous, Groups: []string{user.AllUnauthenticated}},
			expected: with(customSpoofed, http.Header{
				"Impersonate-User":  {user.Anonymous},
				"Impersonate-Group": {user.AllUnauthenticated},
			}),
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			var got http.Header
			backend := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
				got = req.Header.Clone()
			}))
			t.Cleanup(backend.Close)
			target, err := url.Parse(backend.URL)
			require.NoError(t, err)

			opts := cas.opts
			userHeader := opts.UserHeader
			if userHeader == "" {
				userHeader = "X-Remote-User"
			}
			opts.Transport = http.DefaultTransport
			opts.Rewrite = func(pr *httputil.ProxyRequest) {
				pr.SetURL(target)
				// An identity written by Rewrite must not survive either.
				pr.Out.Header.Set(userHeader, "from-rewrite")
			}
			handler, err := New(opts)
			require.NoError(t, err)

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/apis", http.NoBody)
			req.Header = spoofed()
			if cas.user != nil {
				req = req.WithContext(request.WithUser(req.Context(), cas.user))
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			require.Equal(t, http.StatusOK, rec.Code)
			require.NotNil(t, got, "the backend must have been reached")
			assert.Equal(t, cas.expected, identityHeaders(got))
			assert.Equal(t, "kept", got.Get("X-Unrelated"), "unrelated headers must be forwarded")
		})
	}
}

func TestNew_impersonateWithoutUser(t *testing.T) {
	t.Parallel()

	reached := false
	backend := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		reached = true
	}))
	t.Cleanup(backend.Close)
	target, err := url.Parse(backend.URL)
	require.NoError(t, err)

	handler, err := New(Options{
		Rewrite:   func(pr *httputil.ProxyRequest) { pr.SetURL(target) },
		Transport: http.DefaultTransport,
		Identity:  IdentityImpersonate,
	})
	require.NoError(t, err)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/apis", http.NoBody))

	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.False(t, reached, "a request without a user must not reach the backend as the transport's identity")
}

// wrapped hides a transport the way client-go's wrappers do.
type wrapped struct {
	http.RoundTripper
}

func (w wrapped) WrappedRoundTripper() http.RoundTripper {
	return w.RoundTripper
}

func TestNew_validation(t *testing.T) {
	t.Parallel()

	rewrite := func(*httputil.ProxyRequest) {}
	insecure := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
	}

	cases := map[string]struct {
		opts    Options
		wantErr string
	}{
		"valid": {
			opts: Options{Rewrite: rewrite, Transport: http.DefaultTransport, Identity: IdentityNone},
		},
		"no rewrite": {
			opts:    Options{Transport: http.DefaultTransport, Identity: IdentityNone},
			wantErr: "a rewrite function is required",
		},
		"no transport": {
			opts:    Options{Rewrite: rewrite, Identity: IdentityNone},
			wantErr: "a transport is required",
		},
		"no identity": {
			opts:    Options{Rewrite: rewrite, Transport: http.DefaultTransport},
			wantErr: "an identity is required",
		},
		"unknown identity": {
			opts:    Options{Rewrite: rewrite, Transport: http.DefaultTransport, Identity: Identity(99)},
			wantErr: "unknown identity 99",
		},
		"impersonate with passed credentials": {
			opts:    Options{Rewrite: rewrite, Transport: http.DefaultTransport, Identity: IdentityImpersonate, PassCredentials: true},
			wantErr: "passing credentials cannot be combined with impersonation",
		},
		"insecure transport": {
			opts:    Options{Rewrite: rewrite, Transport: insecure, Identity: IdentityNone},
			wantErr: "the transport must verify the backend certificate",
		},
		"insecure transport behind a wrapper": {
			opts:    Options{Rewrite: rewrite, Transport: wrapped{insecure}, Identity: IdentityNone},
			wantErr: "the transport must verify the backend certificate",
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			handler, err := New(cas.opts)
			if cas.wantErr == "" {
				require.NoError(t, err)
				assert.NotNil(t, handler)
				return
			}
			require.ErrorContains(t, err, cas.wantErr)
			assert.Nil(t, handler)
		})
	}
}
