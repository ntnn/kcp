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

// Package mapped serves the mappings of a mapping file as virtual workspaces.
//
// A mapping forwards the requests below its path to a backend, which is told
// who the caller is in the request header identity headers and authorizes the
// request itself. The virtual workspace server authenticates the caller; it
// does not let a caller impersonate, and it does not forward a request it
// could not authenticate.
package mapped

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httputil"
	"strings"

	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	genericapiserver "k8s.io/apiserver/pkg/server"
	"k8s.io/klog/v2"

	"github.com/kcp-dev/virtual-workspace-framework/framework"
	"github.com/kcp-dev/virtual-workspace-framework/pkg/handler"
	"github.com/kcp-dev/virtual-workspace-framework/pkg/rootapiserver"
	"github.com/kcp-dev/virtual-workspace-framework/pkg/routing/forward"

	"github.com/kcp-dev/kcp/pkg/logging"
	"github.com/kcp-dev/kcp/pkg/routing/mapping"
)

// namePrefix starts the names of the virtual workspaces serving mappings.
const namePrefix = "mapped:"

type prefixKeyType int

const prefixKey prefixKeyType = iota

// NewVirtualWorkspaces returns a virtual workspace for every mapping.
// rootPathPrefix is the path all virtual workspaces are served below.
// reserved are the names directly below it that mappings must not use,
// those of the built-in virtual workspaces.
func NewVirtualWorkspaces(rootPathPrefix string, mappings []mapping.Mapping, reserved sets.Set[string]) ([]rootapiserver.NamedVirtualWorkspace, error) {
	vws := make([]rootapiserver.NamedVirtualWorkspace, 0, len(mappings))
	for _, m := range mappings {
		pattern := strings.TrimRight(m.Path, "/")
		if err := validatePath(rootPathPrefix, pattern, reserved); err != nil {
			return nil, fmt.Errorf("invalid mapping for path %q: %w", m.Path, err)
		}

		backend, err := m.BackendURL()
		if err != nil {
			return nil, fmt.Errorf("invalid mapping for path %q: %w", m.Path, err)
		}
		transport, err := m.Transport()
		if err != nil {
			return nil, fmt.Errorf("invalid mapping for path %q: %w", m.Path, err)
		}
		// The caller is authenticated here, so its credentials are not passed on.
		proxy, err := forward.New(forward.Options{
			Rewrite: func(pr *httputil.ProxyRequest) {
				// The backend gets the path the client asked for.
				prefix, _ := pr.In.Context().Value(prefixKey).(string)
				pr.Out.URL.Path = prefix + pr.In.URL.Path
				pr.Out.URL.RawPath = ""
				pr.SetURL(backend)
				pr.SetXForwarded()
			},
			Transport:         transport,
			Identity:          forward.IdentityRequestHeader,
			UserHeader:        m.UserHeader,
			GroupHeader:       m.GroupHeader,
			ExtraHeaderPrefix: m.ExtraHeaderPrefix,
			ErrorLog:          logging.NewReverseProxyErrorLog(klog.Background()),
		})
		if err != nil {
			return nil, fmt.Errorf("invalid mapping for path %q: %w", m.Path, err)
		}

		vws = append(vws, rootapiserver.NamedVirtualWorkspace{
			Name:     namePrefix + pattern,
			Patterns: []string{pattern},
			VirtualWorkspace: &handler.VirtualWorkspace{
				RootPathResolver: framework.RootPathResolverFunc(resolveRootPath),
				Authorizer:       authorizer.AuthorizerFunc(authorize),
				ReadyChecker: framework.ReadyFunc(func() error {
					return nil
				}),
				HandlerFactory: func(genericapiserver.CompletedConfig) (http.Handler, error) {
					return proxy, nil
				},
			},
		})
	}
	return vws, nil
}

func validatePath(rootPathPrefix, path string, reserved sets.Set[string]) error {
	below, ok := strings.CutPrefix(path, strings.TrimRight(rootPathPrefix, "/")+"/")
	if !ok || below == "" {
		return fmt.Errorf("the path must be below %s/", strings.TrimRight(rootPathPrefix, "/"))
	}
	name, _, _ := strings.Cut(below, "/")
	if strings.ContainsAny(name, "{}") {
		return errors.New("the first path element below the prefix must not be a wildcard")
	}
	if reserved.Has(name) {
		return fmt.Errorf("%q is a built-in virtual workspace", name)
	}
	return nil
}

// resolveRootPath claims every request of the mapping and remembers the
// prefix the framework strips, so the backend can get the whole path.
func resolveRootPath(ctx context.Context, match framework.PathMatch) (bool, string, context.Context) {
	prefix := match.PrefixToStrip()
	return true, prefix, context.WithValue(ctx, prefixKey, prefix)
}

// authorize lets authenticated callers through, for the backend to authorize.
func authorize(_ context.Context, attrs authorizer.Attributes) (authorizer.Decision, string, error) {
	// The backend would be told the impersonated identity without anything
	// having checked that the caller may impersonate it.
	if attrs.GetVerb() == "impersonate" {
		return authorizer.DecisionDeny, "impersonation is not permitted through a mapping", nil
	}
	// Without identity headers the backend sees the virtual workspace
	// server's own client certificate.
	if attrs.GetUser() == nil || attrs.GetUser().GetName() == user.Anonymous {
		return authorizer.DecisionDeny, "anonymous requests are not forwarded", nil
	}
	return authorizer.DecisionAllow, "authorization is up to the mapped backend", nil
}
