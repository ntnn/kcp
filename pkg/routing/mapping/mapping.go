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

package mapping

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/kcp-dev/virtual-workspace-framework/framework"
)

// shardsPath is the path of the mapping that stands for the logical clusters
// of all shards.
const shardsPath = "/clusters"

// clusterWildcard is how a mapping path declares the cluster.
const clusterWildcard = "{" + framework.ClusterWildcard + "}"

// wildcardElement matches a path element that is a wildcard for one element.
var wildcardElement = regexp.MustCompile(`^\{[A-Za-z_][A-Za-z0-9_]*\}$`)

// Mapping routes the requests below a path to a backend.
type Mapping struct {
	// Path is the path prefix. It may declare the cluster as {cluster} and
	// hold other wildcards for one path element, as {name}.
	Path              string `json:"path"`
	Backend           string `json:"backend"`
	BackendServerCA   string `json:"backend_server_ca"`
	ProxyClientCert   string `json:"proxy_client_cert"`
	ProxyClientKey    string `json:"proxy_client_key"`
	UserHeader        string `json:"user_header,omitempty"`
	GroupHeader       string `json:"group_header,omitempty"`
	ExtraHeaderPrefix string `json:"extra_header_prefix"`
}

// Load reads the mappings of a mapping file.
func Load(filename string) ([]Mapping, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("reading mapping file: %w", err)
	}

	var mappings []Mapping
	if err := yaml.Unmarshal(data, &mappings); err != nil {
		return nil, fmt.Errorf("parsing mapping file %q: %w", filename, err)
	}

	for _, mapping := range mappings {
		if err := mapping.validate(); err != nil {
			return nil, fmt.Errorf("invalid mapping for path %q: %w", mapping.Path, err)
		}
	}
	return mappings, nil
}

func (mapping Mapping) validate() error {
	if !strings.HasPrefix(mapping.Path, "/") {
		return errors.New("the path must start with /")
	}
	// The shards mapping resolves every path below it itself.
	if strings.HasPrefix(mapping.Path, shardsPath+"/") && !mapping.IsShards() {
		return fmt.Errorf("paths below %s/ are reserved", shardsPath)
	}
	if strings.Count(mapping.Path, clusterWildcard) > 1 {
		return fmt.Errorf("the path declares %s more than once", clusterWildcard)
	}
	for _, element := range strings.Split(mapping.Path, "/") {
		if !strings.ContainsAny(element, "{}") {
			continue
		}
		if !wildcardElement.MatchString(element) || element == "{"+framework.TrailWildcard+"}" {
			return fmt.Errorf("%q is not a wildcard for one path element", element)
		}
	}
	if _, err := mapping.BackendURL(); err != nil {
		return err
	}
	return nil
}

// IsShards reports whether the mapping stands for the logical clusters of all
// shards, whose backend is the shard hosting the requested cluster.
func (mapping Mapping) IsShards() bool {
	return mapping.prefix() == shardsPath
}

// HasCluster reports whether the requests of the mapping are for a cluster.
func (mapping Mapping) HasCluster() bool {
	return mapping.IsShards() || strings.Contains(mapping.Path, clusterWildcard)
}

// BackendURL returns the URL of the backend.
func (mapping Mapping) BackendURL() (*url.URL, error) {
	backend, err := url.Parse(mapping.Backend)
	if err != nil {
		return nil, fmt.Errorf("parsing backend URL %q: %w", mapping.Backend, err)
	}
	return backend, nil
}

// Transport returns a transport that verifies the backend against the
// mapping's CA and presents the mapping's client certificate.
func (mapping Mapping) Transport() (*http.Transport, error) {
	ca, err := os.ReadFile(mapping.BackendServerCA)
	if err != nil {
		return nil, fmt.Errorf("reading CA file %q: %w", mapping.BackendServerCA, err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("CA file %q holds no certificate", mapping.BackendServerCA)
	}

	cert, err := tls.LoadX509KeyPair(mapping.ProxyClientCert, mapping.ProxyClientKey)
	if err != nil {
		return nil, fmt.Errorf("loading client certificate %q with key %q: %w", mapping.ProxyClientCert, mapping.ProxyClientKey, err)
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      roots,
		MinVersion:   tls.VersionTLS12,
	}
	return transport, nil
}

// prefix returns the path without trailing slashes, empty for the root.
func (mapping Mapping) prefix() string {
	return strings.TrimRight(mapping.Path, "/")
}

// patterns returns the http.ServeMux patterns the mapping is routed by.
func (mapping Mapping) patterns() []string {
	prefix := mapping.prefix()
	if prefix == "" {
		return []string{"/"}
	}
	if mapping.IsShards() {
		prefix += "/" + clusterWildcard
	}
	return []string{
		prefix,
		prefix + "/{" + framework.TrailWildcard + "...}",
	}
}
