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

package helpers

import (
	"fmt"
	"os"
	"path/filepath"

	"sigs.k8s.io/yaml"

	"k8s.io/apimachinery/pkg/util/sets"

	"github.com/kcp-dev/sdk/testing/third_party/library-go/crypto"

	"github.com/kcp-dev/kcp/pkg/routing/mapping"
)

const (
	// MappedBackendPath is the path the e2e mapping of the virtual workspaces
	// server is served at.
	MappedBackendPath = "/services/e2e-mapped/clusters/{cluster}"
	// MappedBackendAddress is where the e2e mapping forwards to. A test that
	// exercises the mapping listens there.
	MappedBackendAddress = "localhost:2445"
	// MappedBackendCertFile and MappedBackendKeyFile are the serving
	// certificate of the backend of the e2e mapping, next to the kubeconfig.
	MappedBackendCertFile = "e2e-mapped-backend.crt"
	MappedBackendKeyFile  = "e2e-mapped-backend.key"
)

// WriteVirtualWorkspacesMapping writes a mapping file for the virtual
// workspaces server into dir, with the serving certificate of its backend.
// ca signs the serving certificate and caFile holds its certificate.
// clientCertFile and clientKeyFile are what the server presents to the backend.
func WriteVirtualWorkspacesMapping(dir string, ca *crypto.CA, caFile, clientCertFile, clientKeyFile string) (string, error) {
	if _, _, err := ca.EnsureServerCert(
		filepath.Join(dir, MappedBackendCertFile),
		filepath.Join(dir, MappedBackendKeyFile),
		sets.New("localhost"),
		365,
	); err != nil {
		return "", fmt.Errorf("failed to create serving cert of the mapped backend: %w", err)
	}

	data, err := yaml.Marshal([]mapping.Mapping{{
		Path:            MappedBackendPath,
		Backend:         "https://" + MappedBackendAddress,
		BackendServerCA: caFile,
		ProxyClientCert: clientCertFile,
		ProxyClientKey:  clientKeyFile,
	}})
	if err != nil {
		return "", fmt.Errorf("failed to marshal virtual workspaces mapping: %w", err)
	}

	mappingFile := filepath.Join(dir, "virtual-workspaces-mapping.yaml")
	if err := os.WriteFile(mappingFile, data, 0o600); err != nil {
		return "", fmt.Errorf("failed to write virtual workspaces mapping: %w", err)
	}
	return mappingFile, nil
}
