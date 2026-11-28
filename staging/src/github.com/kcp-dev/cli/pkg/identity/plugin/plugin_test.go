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
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/cli-runtime/pkg/genericclioptions"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"

	kcpkubernetesfake "github.com/kcp-dev/client-go/kubernetes/fake"
	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	cachev1alpha1 "github.com/kcp-dev/sdk/apis/cache/v1alpha1"
	corev1alpha1 "github.com/kcp-dev/sdk/apis/core/v1alpha1"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	kcpfakeclient "github.com/kcp-dev/sdk/client/clientset/versioned/cluster/fake"
	"github.com/kcp-dev/sdk/identity"
)

const (
	// The fake clients address a logical cluster by the value of its annotation,
	// so in these tests the path of a workspace is the name of its logical cluster.
	ownerCluster = "root:org:owner"
	otherCluster = "root:org:other"

	exportName = "widgets"
)

// world is a fake kcp with the holders of a test.
type world struct {
	t *testing.T

	kcp  *kcpfakeclient.ClusterClientset
	kube *kcpkubernetesfake.ClusterClientset
	out  *bytes.Buffer
}

func newWorld(t *testing.T, kcpObjects []runtime.Object, kubeObjects ...runtime.Object) *world {
	t.Helper()

	// The workspaces of the tests, so that a member given by path resolves.
	for _, workspace := range []string{ownerCluster, otherCluster} {
		kcpObjects = append(kcpObjects, &corev1alpha1.LogicalCluster{
			ObjectMeta: metav1.ObjectMeta{
				Name:        corev1alpha1.LogicalClusterName,
				Annotations: map[string]string{logicalcluster.AnnotationKey: workspace},
			},
		})
	}
	return &world{
		t: t,
		// The tracker of NewClientset has no schema for APIExport v1alpha2 and refuses to patch it.
		kcp:  kcpfakeclient.NewSimpleClientset(kcpObjects...), //nolint:staticcheck
		kube: kcpkubernetesfake.NewClientset(kubeObjects...),
		out:  &bytes.Buffer{},
	}
}

// options returns the options of a command that runs in the workspace against the world.
func (w *world) options(workspace string) holderOptions {
	w.t.Helper()

	streams := genericclioptions.IOStreams{In: &bytes.Buffer{}, Out: w.out, ErrOut: &bytes.Buffer{}}
	o := newHolderOptions(streams)
	o.ClientConfig = clientcmd.NewDefaultClientConfig(clientcmdapi.Config{
		CurrentContext: "test",
		Contexts:       map[string]*clientcmdapi.Context{"test": {Cluster: "test", AuthInfo: "test"}},
		Clusters:       map[string]*clientcmdapi.Cluster{"test": {Server: "https://kcp.test/clusters/" + workspace}},
		AuthInfos:      map[string]*clientcmdapi.AuthInfo{"test": {Token: "test"}},
	}, &clientcmd.ConfigOverrides{})
	o.kcpClusterClient = w.kcp
	o.kubeClusterClient = w.kube
	return o
}

// export returns the APIExport of the test in the workspace as the world has it.
func (w *world) export(workspace string) *apisv1alpha2.APIExport {
	w.t.Helper()

	export, err := w.kcp.Cluster(logicalcluster.NewPath(workspace)).ApisV1alpha2().APIExports().Get(w.t.Context(), exportName, metav1.GetOptions{})
	require.NoError(w.t, err)
	return export
}

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	key, err := identity.GenerateMasterKey()
	require.NoError(t, err)
	return key
}

// writeKey writes the private key to a file and returns its path.
func writeKey(t *testing.T, key ed25519.PrivateKey) string {
	t.Helper()
	encoded, err := identity.EncodePrivateKeyPEM(key)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.WriteFile(path, encoded, 0o600))
	return path
}

// writePublicKeys writes the public keys of the private keys to a file and returns its path.
func writePublicKeys(t *testing.T, keys ...ed25519.PrivateKey) string {
	t.Helper()
	var data bytes.Buffer
	for _, key := range keys {
		encoded, err := identity.EncodePublicKeyPEM(identity.PublicKey(key))
		require.NoError(t, err)
		data.Write(encoded)
	}
	path := filepath.Join(t.TempDir(), "public.pem")
	require.NoError(t, os.WriteFile(path, data.Bytes(), 0o600))
	return path
}

// exportIn returns an APIExport in the workspace that holds the identity.
func exportIn(workspace, identityHash string) *apisv1alpha2.APIExport {
	return &apisv1alpha2.APIExport{
		ObjectMeta: metav1.ObjectMeta{
			Name:        exportName,
			Annotations: map[string]string{logicalcluster.AnnotationKey: workspace},
		},
		Status: apisv1alpha2.APIExportStatus{IdentityHash: identityHash},
	}
}

// outsideExport returns an APIExport whose master key is kept outside of kcp,
// as it is after its controller published the anchor.
func outsideExport(workspace string, master ed25519.PrivateKey) *apisv1alpha2.APIExport {
	public := identity.PublicKey(master)
	export := exportIn(workspace, identity.NativeHash(public))
	export.Spec.Identity = &apisv1alpha2.Identity{HolderSpec: identityv1alpha1.HolderSpec{MasterKey: public}}
	export.Status.Identity = &identityv1alpha1.HolderStatus{Anchor: public}
	return export
}

// reference returns the location of the APIExport of the test in the workspace.
func reference(workspace string) identity.HolderReference {
	return identity.HolderReference{Group: "apis.kcp.io", Resource: "apiexports", Cluster: workspace, Name: exportName}
}

// publish moves the signed parts of spec.identity into status.identity, as the controller does once they verify.
func publish(t *testing.T, export *apisv1alpha2.APIExport) *apisv1alpha2.APIExport {
	t.Helper()

	published := export.DeepCopy()
	spec := published.Spec.Identity.HolderSpec
	status := published.Status.Identity
	if spec.Statement != nil {
		if len(spec.Statement.NextMasterKey) > 0 {
			status.Chain = append(status.Chain, *spec.Statement)
			status.Current = nil
		} else {
			status.Current = spec.Statement
		}
	}
	status.PossessionProof = spec.PossessionProof
	status.Certification = spec.Certification
	if spec.Recovery != nil {
		status.Recovery = spec.Recovery
		status.Anchor = spec.Recovery.MasterKey
		status.Chain, status.Current = nil, nil
	}
	return published
}

func TestHolderKindFor(t *testing.T) {
	t.Parallel()

	for name, expected := range map[string]*holderKind{
		"apiexport":                           apiExportKind,
		"APIExports":                          apiExportKind,
		"apiexports.apis.kcp.io":              apiExportKind,
		"clustercachedresource":               clusterCachedResourceKind,
		"clustercachedresources.cache.kcp.io": clusterCachedResourceKind,
	} {
		kind, err := holderKindFor(name)
		require.NoError(t, err, name)
		assert.Same(t, expected, kind, name)
	}
	_, err := holderKindFor("apibinding")
	require.Error(t, err)
}

func TestGetHolder_clusterCachedResource(t *testing.T) {
	t.Parallel()

	w := newWorld(t, []runtime.Object{&cachev1alpha1.ClusterCachedResource{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "sheriffs",
			Annotations: map[string]string{logicalcluster.AnnotationKey: ownerCluster},
		},
		Spec: cachev1alpha1.ClusterCachedResourceSpec{
			Identity: &cachev1alpha1.Identity{
				SecretRef:  &corev1.SecretReference{Namespace: "kcp-system", Name: "sheriffs"},
				HolderSpec: identityv1alpha1.HolderSpec{Hash: "joined"},
			},
		},
		Status: cachev1alpha1.ClusterCachedResourceStatus{IdentityHash: "hash"},
	}})

	h, err := getHolder(t.Context(), w.kcp, clusterCachedResourceKind, logicalcluster.NewPath(ownerCluster), "sheriffs")
	require.NoError(t, err)
	assert.Equal(t, identity.HolderReference{Group: "cache.kcp.io", Resource: "clustercachedresources", Cluster: ownerCluster, Name: "sheriffs"}, h.reference())
	assert.Equal(t, "hash", h.identityHash)
	assert.Equal(t, "joined", h.spec.Hash)
	assert.Equal(t, "sheriffs", h.secretRef.Name)

	_, err = getHolder(t.Context(), w.kcp, clusterCachedResourceKind, logicalcluster.NewPath(ownerCluster), "missing")
	require.Error(t, err)
}

func TestParseReferences(t *testing.T) {
	t.Parallel()

	resolve := func(_ context.Context, path logicalcluster.Path) (logicalcluster.Name, error) {
		if path.String() != "root:org:ws" && path.String() != "root" {
			return "", assert.AnError
		}
		return logicalcluster.Name("resolved-" + path.Base()), nil
	}

	cases := map[string]struct {
		values   []string
		expected []identity.HolderReference
		wantErr  string
	}{
		"none": {expected: []identity.HolderReference{}},
		"cluster name and name": {
			values:   []string{"2kypza5ol6yn1nfz/widgets"},
			expected: []identity.HolderReference{{Group: "apis.kcp.io", Resource: "apiexports", Cluster: "2kypza5ol6yn1nfz", Name: "widgets"}},
		},
		"workspace path is resolved": {
			values: []string{"root:org:ws/widgets", "root/widgets"},
			expected: []identity.HolderReference{
				{Group: "apis.kcp.io", Resource: "apiexports", Cluster: "resolved-ws", Name: "widgets"},
				{Group: "apis.kcp.io", Resource: "apiexports", Cluster: "resolved-root", Name: "widgets"},
			},
		},
		"another kind": {
			values:   []string{"clustercachedresources.cache.kcp.io/abc/sheriffs"},
			expected: []identity.HolderReference{{Group: "cache.kcp.io", Resource: "clustercachedresources", Cluster: "abc", Name: "sheriffs"}},
		},
		"workspace that cannot be resolved": {values: []string{"root:org:gone/widgets"}, wantErr: "root:org:gone/widgets"},
		"unknown kind":                      {values: []string{"apibindings/abc/widgets"}, wantErr: "does not hold an API identity"},
		"name only":                         {values: []string{"widgets"}, wantErr: "expected [resource.group/]cluster/name"},
		"too many parts":                    {values: []string{"a/b/c/d"}, wantErr: "expected [resource.group/]cluster/name"},
		"empty name":                        {values: []string{"abc/"}, wantErr: "must not be empty"},
		"invalid path":                      {values: []string{"root:Org/widgets"}, wantErr: "is no workspace path"},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			references, err := parseReferences(t.Context(), cas.values, apiExportKind, resolve)
			if cas.wantErr != "" {
				require.ErrorContains(t, err, cas.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, cas.expected, references)
		})
	}

	t.Run("at most MaxMembers holders", func(t *testing.T) {
		t.Parallel()

		values := make([]string, identity.MaxMembers+1)
		for i := range values {
			values[i] = "abc/widgets"
		}
		_, err := parseReferences(t.Context(), values, apiExportKind, resolve)
		require.ErrorContains(t, err, "at most")
	})
}

func TestIdentityPatch(t *testing.T) {
	t.Parallel()

	patch, err := identityPatch(map[string]any{
		"statement":       identityv1alpha1.Statement{Version: 1, Generation: 2, Signature: []byte("s")},
		"possessionProof": identityv1alpha1.PossessionProof{Signature: []byte("p")},
		"recovery":        nil,
	})
	require.NoError(t, err)
	assert.JSONEq(t, `{"spec":{"identity":{
		"statement":{"version":1,"algorithm":"","identityHash":"","generation":2,"masterKey":null,"signature":"cw==","members":null,"nextMasterKey":null,"nextMasterProof":null},
		"possessionProof":{"signature":"cA=="},
		"recovery":null
	}}}`, string(patch))
}

func TestKeygen(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	out := &bytes.Buffer{}
	o := NewKeygenOptions(genericclioptions.IOStreams{Out: out, ErrOut: &bytes.Buffer{}})
	require.ErrorContains(t, o.Validate(), "--out is required")

	o.OutFile = filepath.Join(dir, "key.pem")
	o.PublicOutFile = filepath.Join(dir, "key.pub.pem")
	require.NoError(t, o.Validate())
	require.NoError(t, o.Run())

	info, err := os.Stat(o.OutFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(privateKeyFileMode), info.Mode().Perm(), "the private key is readable by its owner only")

	key, err := readPrivateKey(o.OutFile)
	require.NoError(t, err)
	public, err := readPublicKey(o.PublicOutFile)
	require.NoError(t, err)
	assert.Equal(t, identity.PublicKey(key), public)
	assert.Contains(t, out.String(), "Public key:    "+encodeKey(public))
	assert.Contains(t, out.String(), "Identity hash: "+identity.NativeHash(public))
	assert.NotContains(t, out.String(), "PRIVATE KEY")

	decoded, err := decodePublicKey(encodeKey(public))
	require.NoError(t, err)
	assert.Equal(t, public, decoded)

	require.ErrorContains(t, o.Run(), "exists", "an existing key is never overwritten")
	again, err := readPrivateKey(o.OutFile)
	require.NoError(t, err)
	assert.Equal(t, key, again)
}

func TestKeyFiles(t *testing.T) {
	t.Parallel()

	key := newKey(t)

	_, err := readPrivateKey(filepath.Join(t.TempDir(), "missing"))
	require.Error(t, err)
	_, err = readPrivateKey(writePublicKeys(t, key))
	require.ErrorContains(t, err, "PUBLIC KEY")
	_, err = readPublicKey(writePublicKeys(t, key, newKey(t)))
	require.ErrorContains(t, err, "expected 1")
	_, err = decodePublicKey("not base64!")
	require.ErrorContains(t, err, "not base64")
	_, err = decodePublicKey("c2hvcnQ=")
	require.ErrorContains(t, err, "expected 32")

	large := filepath.Join(t.TempDir(), "large")
	require.NoError(t, os.WriteFile(large, make([]byte, maxKeyFileSize+1), 0o600))
	_, err = readPrivateKey(large)
	require.ErrorContains(t, err, "at most")
}
