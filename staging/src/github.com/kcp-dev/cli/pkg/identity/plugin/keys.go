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

package plugin

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kcp-dev/logicalcluster/v3"
	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	kcpclientset "github.com/kcp-dev/sdk/client/clientset/versioned/cluster"
	"github.com/kcp-dev/sdk/identity"
)

// maxKeyFileSize bounds what is read of a key file. A PEM block of an Ed25519 key has less than 200 bytes.
const maxKeyFileSize = 64 * 1024

// readKeyFile reads a file that holds a key.
func readKeyFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxKeyFileSize {
		return nil, fmt.Errorf("%s has %d bytes, a key file has at most %d", path, info.Size(), maxKeyFileSize)
	}
	return os.ReadFile(path)
}

// readPrivateKey reads an Ed25519 private key from a PEM file.
func readPrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := readKeyFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading private key: %w", err)
	}
	key, err := identity.ParsePrivateKeyPEM(data)
	if err != nil {
		return nil, fmt.Errorf("reading private key %s: %w", path, err)
	}
	return key, nil
}

// readPublicKey reads the one Ed25519 public key of a PEM file.
func readPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := readKeyFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading public key: %w", err)
	}
	keys, err := identity.ParsePublicKeys(data)
	if err != nil {
		return nil, fmt.Errorf("reading public key %s: %w", path, err)
	}
	if len(keys) != 1 {
		return nil, fmt.Errorf("%s has %d public keys, expected 1", path, len(keys))
	}
	return keys[0], nil
}

// decodePublicKey reads an Ed25519 public key in base64, as it is written in spec.identity.masterKey.
func decodePublicKey(encoded string) (ed25519.PublicKey, error) {
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("public key is not base64: %w", err)
	}
	if len(key) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key has %d bytes, expected %d", len(key), ed25519.PublicKeySize)
	}
	return key, nil
}

// encodeKey returns a public key in base64, as it is written in spec.identity.masterKey.
func encodeKey(key ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(key)
}

// clusterResolver returns the name of the logical cluster behind a workspace path.
type clusterResolver func(ctx context.Context, path logicalcluster.Path) (logicalcluster.Name, error)

// resolveClusterWith returns a clusterResolver that asks the workspace itself.
func resolveClusterWith(client kcpclientset.ClusterInterface) clusterResolver {
	return func(ctx context.Context, path logicalcluster.Path) (logicalcluster.Name, error) {
		logicalCluster, err := client.Cluster(path).CoreV1alpha1().LogicalClusters().Get(ctx, corev1alpha1.LogicalClusterName, metav1.GetOptions{})
		if err != nil {
			return "", fmt.Errorf("resolving workspace %s: %w", path, err)
		}
		name := logicalcluster.From(logicalCluster)
		if name.Empty() {
			return "", fmt.Errorf("workspace %s does not say which logical cluster it is", path)
		}
		return name, nil
	}
}

// parseReferences reads holder references of the form [resource.group/]cluster/name.
// defaults gives group and resource of a reference without them.
// A cluster with a colon, or root, is a workspace path and is resolved to the name of its logical cluster.
func parseReferences(ctx context.Context, values []string, defaults *holderKind, resolve clusterResolver) ([]identity.HolderReference, error) {
	references := make([]identity.HolderReference, 0, len(values))
	for _, value := range values {
		parts := strings.Split(value, "/")
		reference := identity.HolderReference{Group: defaults.group, Resource: defaults.resource}
		switch len(parts) {
		case 2:
		case 3:
			kind, err := holderKindFor(parts[0])
			if err != nil {
				return nil, fmt.Errorf("holder %q: %w", value, err)
			}
			reference.Group, reference.Resource = kind.group, kind.resource
			parts = parts[1:]
		default:
			return nil, fmt.Errorf("holder %q: expected [resource.group/]cluster/name", value)
		}
		if parts[0] == "" || parts[1] == "" {
			return nil, fmt.Errorf("holder %q: cluster and name must not be empty", value)
		}
		reference.Cluster, reference.Name = parts[0], parts[1]

		if path := logicalcluster.NewPath(parts[0]); strings.Contains(parts[0], ":") || parts[0] == "root" {
			if !path.IsValid() {
				return nil, fmt.Errorf("holder %q: %q is no workspace path", value, parts[0])
			}
			cluster, err := resolve(ctx, path)
			if err != nil {
				return nil, fmt.Errorf("holder %q: %w", value, err)
			}
			reference.Cluster = cluster.String()
		}
		references = append(references, reference)
	}
	if len(references) > identity.MaxMembers {
		return nil, fmt.Errorf("%d holders named, an identity has at most %d", len(references), identity.MaxMembers)
	}
	return references, nil
}

// formatReference returns a holder reference in the form parseReferences reads.
func formatReference(reference identity.HolderReference) string {
	return fmt.Sprintf("%s.%s/%s/%s", reference.Resource, reference.Group, reference.Cluster, reference.Name)
}

// errNoState means the holder publishes nothing a state of its identity could be verified from.
var errNoState = errors.New("the holder publishes no state of its identity")

// verifiedState returns the state of the identity as the holder publishes it, verified here.
// Nothing a condition or another status field says is taken for it.
func verifiedState(h *holder, platformKeys []ed25519.PublicKey) (identity.State, error) {
	if h.identityHash == "" || h.status == nil || len(h.status.Anchor) == 0 {
		return identity.State{}, errNoState
	}
	return identity.Verify(h.identityHash, identity.RecordFromAPI(h.status), platformKeys)
}
