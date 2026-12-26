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
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/endpoints/request"

	"github.com/kcp-dev/virtual-workspace-framework/pkg/hops"
)

// backend is a transport that records the request it is given
// instead of sending it.
type backend struct {
	got *http.Request
	// body is what the request carried.
	body string
}

func (b *backend) RoundTrip(req *http.Request) (*http.Response, error) {
	b.got = req
	if req.Body != nil {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		b.body = string(body)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       http.NoBody,
		Request:    req,
	}, nil
}

// header returns the headers of the request the backend got.
func (b *backend) header(t *testing.T) http.Header {
	t.Helper()

	require.NotNil(t, b.got, "the request must reach the backend")
	header := b.got.Header.Clone()
	// httputil.ReverseProxy sets it to keep the transport from adding its own.
	if header.Get("User-Agent") == "" {
		header.Del("User-Agent")
	}
	return header
}

// toBackend is a Target that sends every request to the same URL.
func toBackend(*http.Request) (*url.URL, error) {
	return url.Parse("https://backend.example.io/base/apis/v1?watch=true")
}

// alice is the user of the requests in these tests.
func alice() user.Info {
	return &user.DefaultInfo{
		Name:   "alice",
		UID:    "uid-alice",
		Groups: []string{"team-a", "team-b"},
		Extra: map[string][]string{
			"authentication.kcp.io/scopes": {"cluster:abc"},
		},
	}
}

// aliceInRequestHeaders is what a backend gets for alice with IdentityRequestHeader.
func aliceInRequestHeaders() http.Header {
	return http.Header{
		"X-Remote-User":  {"alice"},
		"X-Remote-Group": {"team-a", "team-b"},
		"X-Remote-Extra-Authentication.kcp.io%2fscopes": {"cluster:abc"},
	}
}

// aliceImpersonated is what a backend gets for alice with IdentityImpersonate.
func aliceImpersonated() http.Header {
	return http.Header{
		"Impersonate-User":  {"alice"},
		"Impersonate-Uid":   {"uid-alice"},
		"Impersonate-Group": {"team-a", "team-b"},
		"Impersonate-Extra-Authentication.kcp.io%2fscopes": {"cluster:abc"},
	}
}

// inbound returns a request for the forwarder under test.
// u is the authenticated user, none if nil.
func inbound(t *testing.T, u user.Info, header http.Header) *http.Request {
	t.Helper()

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://front.example.io/clusters/abc/apis/v1?watch=false", http.NoBody)
	req.Header = header
	if u != nil {
		req = req.WithContext(request.WithUser(req.Context(), u))
	}
	return req
}

// spoofed returns the headers of a client that tries to pass for bob
// in every way a backend could believe.
func spoofed() http.Header {
	return http.Header{
		"Accept":                        {"application/json"},
		"User-Agent":                    {"kubectl"},
		"Authorization":                 {"Bearer token"},
		"Impersonate-User":              {"bob"},
		"Impersonate-Group":             {"system:masters"},
		"Impersonate-Uid":               {"uid-bob"},
		"Impersonate-Extra-Scopes":      {"all"},
		"X-Remote-User":                 {"bob"},
		"X-Remote-Group":                {"system:masters"},
		"X-Remote-Uid":                  {"uid-bob"},
		"X-Remote-Extra-Scopes":         {"all"},
		"X-Backend-User":                {"bob"},
		"X-Backend-Group":               {"system:masters"},
		"X-Backend-Extra-Scopes":        {"all"},
		"X-Forwarded-For":               {"198.51.100.1"},
		"X-Forwarded-Host":              {"evil.example.io"},
		hops.Header:                     {"0"},
		"X-Something-Nobody-Thought-Of": {"value"},
		"Cookie":                        {"session=bob"},
		"Proxy-Authorization":           {"Basic Ym9i"},
		"X-Remote-Extra-Authentication.kcp.io%2fscopes": {"cluster:other"},
	}
}

// forwarded is what a forwarder sets on every request:
// the address, host and scheme of the test client, and the first hop.
func forwarded() http.Header {
	return http.Header{
		hops.Header:         {"1"},
		"X-Forwarded-For":   {"192.0.2.1"},
		"X-Forwarded-Host":  {"front.example.io"},
		"X-Forwarded-Proto": {"https"},
	}
}

// with returns base extended by the other headers.
func with(base http.Header, others ...http.Header) http.Header {
	merged := base.Clone()
	for _, other := range others {
		for name, values := range other {
			merged[name] = values
		}
	}
	return merged
}

// The backend must get exactly the allowed headers and the identity of the
// user, whatever else the client sends.
func TestForwarder_Headers(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		opts     Options
		user     user.Info
		expected http.Header
	}{
		"nothing allowed": {
			opts: Options{
				Identity: IdentityRequestHeader,
			},
			user:     alice(),
			expected: with(forwarded(), aliceInRequestHeaders()),
		},
		"safe headers allowed": {
			opts: Options{
				Identity:       IdentityRequestHeader,
				AllowedHeaders: SafeAllowedHeaders(),
			},
			user: alice(),
			expected: with(forwarded(), aliceInRequestHeaders(), http.Header{
				"Accept":     {"application/json"},
				"User-Agent": {"kubectl"},
			}),
		},
		"prefix allowed": {
			opts: Options{
				Identity:              IdentityRequestHeader,
				AllowedHeaderPrefixes: []string{"X-Something-"},
			},
			user: alice(),
			expected: with(forwarded(), aliceInRequestHeaders(), http.Header{
				"X-Something-Nobody-Thought-Of": {"value"},
			}),
		},
		"request headers with the names the backend reads": {
			opts: Options{
				Identity:          IdentityRequestHeader,
				UserHeader:        "X-Backend-User",
				GroupHeader:       "X-Backend-Group",
				ExtraHeaderPrefix: "X-Backend-Extra-",
			},
			user: alice(),
			expected: with(forwarded(), http.Header{
				"X-Backend-User":  {"alice"},
				"X-Backend-Group": {"team-a", "team-b"},
				"X-Backend-Extra-Authentication.kcp.io%2fscopes": {"cluster:abc"},
			}),
		},
		"request headers carry an anonymous user": {
			opts: Options{
				Identity: IdentityRequestHeader,
			},
			user: &user.DefaultInfo{
				Name:   user.Anonymous,
				Groups: []string{user.AllUnauthenticated},
			},
			expected: with(forwarded(), http.Header{
				"X-Remote-User":  {user.Anonymous},
				"X-Remote-Group": {user.AllUnauthenticated},
			}),
		},
		"request headers next to the token of the client": {
			opts: Options{
				Identity:       IdentityRequestHeader,
				AllowedHeaders: []string{"Authorization"},
			},
			user: alice(),
			expected: with(forwarded(), aliceInRequestHeaders(), http.Header{
				"Authorization": {"Bearer token"},
			}),
		},
		// What a front-proxy does: the shard decides whether alice may be bob.
		"request headers next to the impersonation the client asks for": {
			opts: Options{
				Identity:              IdentityRequestHeader,
				AllowedHeaderPrefixes: []string{"Impersonate-"},
			},
			user: alice(),
			expected: with(forwarded(), aliceInRequestHeaders(), http.Header{
				"Impersonate-User":         {"bob"},
				"Impersonate-Group":        {"system:masters"},
				"Impersonate-Uid":          {"uid-bob"},
				"Impersonate-Extra-Scopes": {"all"},
			}),
		},
		"impersonation carries the user of the request": {
			opts: Options{
				Identity: IdentityImpersonate,
			},
			user:     alice(),
			expected: with(forwarded(), aliceImpersonated()),
		},
		"impersonation next to the token of the client": {
			opts: Options{
				Identity:       IdentityImpersonate,
				AllowedHeaders: []string{"Authorization"},
			},
			user: alice(),
			expected: with(forwarded(), aliceImpersonated(), http.Header{
				"Authorization": {"Bearer token"},
			}),
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			recorder := &backend{}
			cas.opts.Target = toBackend
			cas.opts.Transport = recorder
			fwd, err := New(cas.opts)
			require.NoError(t, err)

			rec := httptest.NewRecorder()
			fwd.ServeHTTP(rec, inbound(t, cas.user, spoofed()))

			require.Equal(t, http.StatusOK, rec.Code)
			assert.Equal(t, cas.expected, recorder.header(t))
		})
	}
}

// A client must not be able to remove the identity by naming its headers
// in Connection, which makes a proxy delete them.
func TestForwarder_ConnectionHeader(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		identity Identity
		expected http.Header
	}{
		"request headers": {
			identity: IdentityRequestHeader,
			expected: with(forwarded(), aliceInRequestHeaders()),
		},
		"impersonation": {
			identity: IdentityImpersonate,
			expected: with(forwarded(), aliceImpersonated()),
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			recorder := &backend{}
			fwd, err := New(Options{
				Target:    toBackend,
				Transport: recorder,
				Identity:  cas.identity,
			})
			require.NoError(t, err)

			header := http.Header{
				"Connection": {
					"X-Remote-User, X-Remote-Group, X-Remote-Extra-Authentication.kcp.io%2fscopes",
					"Impersonate-User, Impersonate-Group, Impersonate-Uid, Impersonate-Extra-Authentication.kcp.io%2fscopes",
					"X-Kcp-Hops, X-Forwarded-For",
				},
			}
			rec := httptest.NewRecorder()
			fwd.ServeHTTP(rec, inbound(t, alice(), header))

			require.Equal(t, http.StatusOK, rec.Code)
			assert.Equal(t, cas.expected, recorder.header(t))
		})
	}
}

// The backend gets a request built from nothing:
// what is not copied on purpose does not arrive.
func TestForwarder_Request(t *testing.T) {
	t.Parallel()

	recorder := &backend{}
	fwd, err := New(Options{
		Target:    toBackend,
		Transport: recorder,
		Identity:  IdentityRequestHeader,
	})
	require.NoError(t, err)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, "https://front.example.io/clusters/abc/apis/v1?watch=false", strings.NewReader("the body"))
	req.Trailer = http.Header{"X-Remote-User": {"bob"}}
	req.TransferEncoding = []string{"chunked"}
	req = req.WithContext(request.WithUser(req.Context(), alice()))

	rec := httptest.NewRecorder()
	fwd.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	got := recorder.got
	require.NotNil(t, got, "the request must reach the backend")

	assert.Equal(t, http.MethodPatch, got.Method)
	assert.Equal(t, "https://backend.example.io/base/apis/v1?watch=true", got.URL.String(), "the request must go to the target and nowhere else")
	assert.Equal(t, "the body", recorder.body)
	assert.Equal(t, int64(len("the body")), got.ContentLength)

	assert.Empty(t, got.Host, "the Host header must be the one of the target")
	assert.Empty(t, got.Trailer, "trailers must not be forwarded")
	assert.Empty(t, got.TransferEncoding)
}

func TestForwarder_TargetRefused(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		// target is the URL the Target function returns,
		// unless targetErr or noTarget is set.
		target    string
		targetErr error
		noTarget  bool
	}{
		"target fails": {
			targetErr: errors.New("shard two of datacenter north is gone"),
		},
		"not https": {
			target: "http://backend.example.io/apis/v1",
		},
		"no scheme": {
			target: "//backend.example.io/apis/v1",
		},
		"no host": {
			target: "https:///apis/v1",
		},
		"no path": {
			target: "https://backend.example.io",
		},
		"only a path": {
			target: "/apis/v1",
		},
		"no target and no error": {
			noTarget: true,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			recorder := &backend{}
			fwd, err := New(Options{
				Target: func(*http.Request) (*url.URL, error) {
					if cas.targetErr != nil {
						return nil, cas.targetErr
					}
					if cas.noTarget {
						return nil, nil //nolint:nilnil // what a careless Target does
					}
					return url.Parse(cas.target)
				},
				Transport: recorder,
				Identity:  IdentityRequestHeader,
			})
			require.NoError(t, err)

			rec := httptest.NewRecorder()
			fwd.ServeHTTP(rec, inbound(t, alice(), nil))

			assert.Equal(t, http.StatusInternalServerError, rec.Code)
			assert.Nil(t, recorder.got, "the request must not reach the backend")
			assert.NotContains(t, rec.Body.String(), "datacenter", "the answer must not carry the error of the target")
			assert.NotContains(t, rec.Body.String(), "backend.example.io", "the answer must not carry the target")
		})
	}
}

// Without a user the backend would see the identity of the transport.
func TestForwarder_WithoutUser(t *testing.T) {
	t.Parallel()

	cases := map[string]Identity{
		"request headers": IdentityRequestHeader,
		"impersonation":   IdentityImpersonate,
	}

	for title, identity := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			recorder := &backend{}
			fwd, err := New(Options{
				Target:    toBackend,
				Transport: recorder,
				Identity:  identity,
			})
			require.NoError(t, err)

			rec := httptest.NewRecorder()
			fwd.ServeHTTP(rec, inbound(t, nil, nil))

			assert.Equal(t, http.StatusInternalServerError, rec.Code)
			assert.Nil(t, recorder.got, "the request must not reach the backend")
		})
	}
}

func TestForwarder_Hops(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		// inbound is the hop header of the request, none if empty.
		inbound string
		code    int
		// outbound is the hop header the backend gets, empty if it gets no request.
		outbound string
	}{
		"first hop": {
			inbound:  "",
			code:     http.StatusOK,
			outbound: "1",
		},
		"a hop is added to the count of the request": {
			inbound:  "2",
			code:     http.StatusOK,
			outbound: "3",
		},
		"a request at the limit is not forwarded": {
			inbound: "4",
			code:    http.StatusLoopDetected,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			recorder := &backend{}
			fwd, err := New(Options{
				Target:    toBackend,
				Transport: recorder,
				Identity:  IdentityRequestHeader,
			})
			require.NoError(t, err)

			header := http.Header{}
			if cas.inbound != "" {
				header.Set(hops.Header, cas.inbound)
			}
			rec := httptest.NewRecorder()
			fwd.ServeHTTP(rec, inbound(t, alice(), header))

			require.Equal(t, cas.code, rec.Code)
			if cas.outbound == "" {
				assert.Nil(t, recorder.got, "the request must not reach the backend")
				return
			}
			assert.Equal(t, cas.outbound, recorder.header(t).Get(hops.Header))
		})
	}
}

// A forwarder must refuse an allow-list that lets a client send
// a header the forwarder sets itself.
func TestNew_AllowedHeaders(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		identity Identity
		// userHeader is the name the backend reads the user from, X-Remote-User if empty.
		userHeader string
		headers    []string
		prefixes   []string
		wantErr    bool
	}{
		"user header of the backend": {
			identity:   IdentityRequestHeader,
			userHeader: "X-Backend-User",
			headers:    []string{"X-Backend-User"},
			wantErr:    true,
		},
		// Another server on the way may still believe the usual name.
		"usual user header although the backend reads another": {
			identity:   IdentityRequestHeader,
			userHeader: "X-Backend-User",
			headers:    []string{"X-Remote-User"},
			wantErr:    true,
		},
		"prefix covering the user header of the backend": {
			identity:   IdentityRequestHeader,
			userHeader: "X-Backend-User",
			prefixes:   []string{"X-Backend-"},
			wantErr:    true,
		},
		"user header that is an impersonation header": {
			identity:   IdentityRequestHeader,
			userHeader: "Impersonate-User",
			wantErr:    true,
		},
		"user header that is the hop header": {
			identity:   IdentityRequestHeader,
			userHeader: hops.Header,
			wantErr:    true,
		},
		"safe headers": {
			identity: IdentityRequestHeader,
			headers:  SafeAllowedHeaders(),
		},
		"token of the client": {
			identity: IdentityRequestHeader,
			headers:  []string{"Authorization"},
		},
		"prefix that covers nothing the forwarder sets": {
			identity: IdentityRequestHeader,
			prefixes: []string{"Sec-Websocket-"},
		},
		"request header, in any case": {
			identity: IdentityRequestHeader,
			headers:  []string{"x-remote-user"},
			wantErr:  true,
		},
		"request header with impersonation": {
			identity: IdentityImpersonate,
			headers:  []string{"X-Remote-User"},
			wantErr:  true,
		},
		"prefix covering the request headers": {
			identity: IdentityRequestHeader,
			prefixes: []string{"X-"},
			wantErr:  true,
		},
		"prefix inside the request headers": {
			identity: IdentityRequestHeader,
			prefixes: []string{"X-Remote-Extra-Scopes"},
			wantErr:  true,
		},
		"hop header": {
			identity: IdentityRequestHeader,
			headers:  []string{hops.Header},
			wantErr:  true,
		},
		"prefix covering the hop header": {
			identity: IdentityRequestHeader,
			prefixes: []string{"X-Kcp-"},
			wantErr:  true,
		},
		"empty prefix": {
			identity: IdentityRequestHeader,
			prefixes: []string{""},
			wantErr:  true,
		},
		// With request headers the backend decides about an impersonation the client asks for.
		"impersonation header next to request headers": {
			identity: IdentityRequestHeader,
			headers:  []string{"Impersonate-User"},
		},
		"impersonation prefix next to request headers": {
			identity: IdentityRequestHeader,
			prefixes: []string{"Impersonate-"},
		},
		// With impersonation the forwarder writes these headers itself:
		// what a client sends must not end up next to them.
		"impersonation header with impersonation": {
			identity: IdentityImpersonate,
			headers:  []string{"Impersonate-Group"},
			wantErr:  true,
		},
		"impersonation prefix with impersonation": {
			identity: IdentityImpersonate,
			prefixes: []string{"Impersonate-"},
			wantErr:  true,
		},
		"prefix that starts the impersonation headers with impersonation": {
			identity: IdentityImpersonate,
			prefixes: []string{"Imp"},
			wantErr:  true,
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			_, err := New(Options{
				Target:                toBackend,
				Transport:             &backend{},
				Identity:              cas.identity,
				UserHeader:            cas.userHeader,
				AllowedHeaders:        cas.headers,
				AllowedHeaderPrefixes: cas.prefixes,
			})
			if cas.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}
