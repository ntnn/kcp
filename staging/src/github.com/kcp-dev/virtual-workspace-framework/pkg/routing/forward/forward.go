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
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"

	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/endpoints/handlers/responsewriters"
	"k8s.io/apiserver/pkg/endpoints/request"

	"github.com/kcp-dev/virtual-workspace-framework/pkg/authheaders"
	"github.com/kcp-dev/virtual-workspace-framework/pkg/impersonation"
)

// Options configures a forwarder.
type Options struct {
	// Rewrite points the outbound request at the backend.
	// It runs before the identity is applied, so it cannot change it.
	Rewrite func(*httputil.ProxyRequest)
	// Transport reaches the backend.
	Transport http.RoundTripper
	Identity  Identity
	// PassCredentials forwards the caller's Authorization and impersonation
	// headers for the backend to evaluate. Not valid with IdentityImpersonate.
	PassCredentials bool

	// UserHeader, GroupHeader and ExtraHeaderPrefix name the request header
	// identity headers of the backend. They default to the authheaders defaults.
	UserHeader        string
	GroupHeader       string
	ExtraHeaderPrefix string

	// ErrorHandler and ErrorLog are passed to the reverse proxy.
	ErrorHandler func(http.ResponseWriter, *http.Request, error)
	ErrorLog     *log.Logger
}

func (o *Options) validate() error {
	if o.Rewrite == nil {
		return errors.New("a rewrite function is required")
	}
	if o.Transport == nil {
		return errors.New("a transport is required")
	}
	if err := verifiesBackend(o.Transport); err != nil {
		return err
	}
	switch o.Identity {
	case IdentityNone, IdentityRequestHeader:
	case IdentityImpersonate:
		if o.PassCredentials {
			return errors.New("passing credentials cannot be combined with impersonation")
		}
	case identityUnset:
		return errors.New("an identity is required")
	default:
		return fmt.Errorf("unknown identity %d", o.Identity)
	}
	if o.UserHeader == "" {
		o.UserHeader = authheaders.DefaultUserHeader
	}
	if o.GroupHeader == "" {
		o.GroupHeader = authheaders.DefaultGroupHeader
	}
	if o.ExtraHeaderPrefix == "" {
		o.ExtraHeaderPrefix = authheaders.DefaultExtraHeaderPrefix
	}
	return nil
}

// New returns a handler that forwards requests to a backend.
func New(opts Options) (http.Handler, error) {
	if err := opts.validate(); err != nil {
		return nil, fmt.Errorf("invalid forwarder options: %w", err)
	}

	transport := opts.Transport
	if opts.Identity == IdentityImpersonate {
		transport = impersonatingTransport{delegate: transport}
	}

	proxy := &httputil.ReverseProxy{
		Transport:    transport,
		ErrorHandler: opts.ErrorHandler,
		ErrorLog:     opts.ErrorLog,
		Rewrite: func(pr *httputil.ProxyRequest) {
			opts.Rewrite(pr)
			opts.applyIdentity(pr)
		},
	}
	if opts.Identity != IdentityImpersonate {
		return proxy, nil
	}

	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if _, ok := request.UserFrom(req.Context()); !ok {
			responsewriters.InternalError(w, req, errNoUser)
			return
		}
		proxy.ServeHTTP(w, req)
	}), nil
}

func (o *Options) applyIdentity(pr *httputil.ProxyRequest) {
	header := pr.Out.Header

	authheaders.ClearAuthHeaders(header, o.UserHeader, o.GroupHeader, o.ExtraHeaderPrefix)
	if !o.PassCredentials {
		header.Del("Authorization")
		impersonation.ScrubHeaders(header)
	}

	if o.Identity != IdentityRequestHeader {
		return
	}
	u, ok := request.UserFrom(pr.In.Context())
	if !ok || u.GetName() == user.Anonymous {
		return
	}
	authheaders.SetAuthHeaders(header, u, o.UserHeader, o.GroupHeader, o.ExtraHeaderPrefix)
}
