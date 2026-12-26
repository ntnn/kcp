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
	"net/url"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apiserver/pkg/endpoints/handlers/responsewriters"
	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/klog/v2"

	"github.com/kcp-dev/virtual-workspace-framework/pkg/hops"
)

// Options configures a forwarder.
type Options struct {
	// Target returns the URL a request is forwarded to.
	Target func(req *http.Request) (*url.URL, error)

	// Transport reaches the backend.
	Transport http.RoundTripper

	// Identity is how the backend learns who the caller is.
	Identity Identity

	// UserHeader, GroupHeader and ExtraHeaderPrefix name the headers IdentityRequestHeader sets,
	// for a backend that does not read X-Remote-User, X-Remote-Group and X-Remote-Extra-.
	// Headers starting with X-Remote- are never forwarded, regardless of what is set here.
	UserHeader        string
	GroupHeader       string
	ExtraHeaderPrefix string

	// AllowedHeaders names the request headers that are forwarded.
	// Every other request header is dropped. See DefaultAllowedHeaders.
	AllowedHeaders []string

	// AllowedHeaderPrefixes forwards every request header starting with one of them.
	// Prefer AllowedHeaders: a prefix also admits headers nobody thought of.
	AllowedHeaderPrefixes []string

	// ErrorHandler and ErrorLog are those of httputil.ReverseProxy.
	ErrorHandler func(http.ResponseWriter, *http.Request, error)
	ErrorLog     *log.Logger
}

func (o *Options) validate() error {
	if o.Target == nil {
		return errors.New("a target is required")
	}
	if o.Transport == nil {
		return errors.New("a transport is required")
	}
	if err := o.Identity.validate(); err != nil {
		return err
	}
	if err := o.validateRequestHeaders(); err != nil {
		return err
	}
	return o.validateAllowedHeaders()
}

// forwarder is the handler New returns.
type forwarder struct {
	opts   Options
	codecs serializer.CodecFactory
}

// New returns a handler that forwards requests to a backend.
func New(opts Options) (http.Handler, error) {
	if err := opts.validate(); err != nil {
		return nil, fmt.Errorf("invalid forwarder options: %w", err)
	}

	scheme := runtime.NewScheme()
	scheme.AddUnversionedTypes(metav1.Unversioned, &metav1.Status{})

	return &forwarder{
		opts:   opts,
		codecs: serializer.NewCodecFactory(scheme),
	}, nil
}

func (fwd *forwarder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	ctx := req.Context()
	logger := klog.FromContext(ctx)

	inboundHops := hops.From(req.Header)
	if hops.Exceeded(inboundHops) {
		logger.Info("refusing to forward request: forwarded too often, the targets likely form a loop", "hops", inboundHops)
		fwd.respond(w, req, http.StatusLoopDetected, "the request was forwarded too often, the targets form a loop")
		return
	}

	// Without a user the backend would see the identity of the transport.
	if _, ok := request.UserFrom(ctx); !ok {
		logger.Error(nil, "refusing to forward request, no user information to forward")
		fwd.respond(w, req, http.StatusInternalServerError, "unable to forward the request")
		return
	}

	target, err := fwd.opts.Target(req)
	if err != nil {
		logger.Error(err, "getting target URL errored")
		fwd.respond(w, req, http.StatusInternalServerError, "unable to forward the request")
		return
	}
	if target == nil {
		logger.Error(err, "returned target is nil")
		fwd.respond(w, req, http.StatusInternalServerError, "unable to forward the request")
		return
	}
	if target.Scheme != "https" {
		logger.Error(nil, "scheme is not https")
		fwd.respond(w, req, http.StatusInternalServerError, "unable to forward the request")
		return
	}
	if target.Host == "" || target.Path == "" {
		// TODO(ntnn): This one I'm not sure if that is a good idea.
		// We'll see what breaks, but I'd rather have this than
		// a forward to `/metrics` exposing all metrics of a shard
		// through a mount.
		logger.Error(nil, "host or path is empty")
		fwd.respond(w, req, http.StatusInternalServerError, "unable to forward the request")
		return
	}

	proxy := &httputil.ReverseProxy{
		Transport:    fwd.opts.Transport,
		ErrorHandler: fwd.opts.ErrorHandler,
		ErrorLog:     fwd.opts.ErrorLog,
		Rewrite: func(pr *httputil.ProxyRequest) {
			fwd.rewrite(pr, target, inboundHops)
		},
	}

	proxy.ServeHTTP(w, req)
}

// rewrite replaces the outbound request with a new one built from scratch.
func (fwd *forwarder) rewrite(pr *httputil.ProxyRequest, target *url.URL, inboundHops int) {
	header := fwd.allowedHeaders(pr.Out.Header)

	user, ok := request.UserFrom(pr.In.Context())
	if !ok {
		// This is a safeguard - this should never happen. Every request
		// to be forwarded should have some form of user information
		// stamped on it.
		// This is a fail-safe to prevent forwarding a request without any
		// user information - or worse as the system identity.
		panic("forward received a rewrite request without user information")
	}

	switch fwd.opts.Identity {
	case IdentityRequestHeader:
		fwd.opts.setRequestHeaders(header, user)
	case IdentityImpersonate:
		setImpersonationHeaders(header, user)
	default:
		// This is a safeguard - this should never happen. The identity
		// is already ensured when validating options.
		// This is a fail-safe to prevent forwarding a request without any
		// user information - or worse as the system identity.
		panic("neither request header nor impersonation identity is set")
	}

	hops.Set(header, inboundHops+1)

	fresh := &http.Request{
		Method: pr.In.Method,
		URL:    target,
		Header: header,
		// As httputil.ReverseProxy prepared them: no body for an empty one.
		Body:          pr.Out.Body,
		ContentLength: pr.Out.ContentLength,
	}
	*pr.Out = *fresh.WithContext(pr.Out.Context())

	pr.SetXForwarded()
}

func (fwd *forwarder) respond(w http.ResponseWriter, req *http.Request, code int32, message string) {
	responsewriters.ErrorNegotiated(
		&apierrors.StatusError{
			ErrStatus: metav1.Status{
				Status:  metav1.StatusFailure,
				Code:    code,
				Message: message,
			},
		},
		fwd.codecs, schema.GroupVersion{}, w, req,
	)
}
