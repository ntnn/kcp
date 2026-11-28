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

package identity

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	"github.com/kcp-dev/sdk/apis/core"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/apis/third_party/conditions/util/conditions"
	kcptesting "github.com/kcp-dev/sdk/testing"

	"github.com/kcp-dev/kcp/pkg/identity"
	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// F3: a new export gets a native identity: its hash is the digest of the master public key.
func TestNativeIdentity(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	server := kcptesting.SharedKcpServer(t)
	c := newClients(t, server.BaseConfig(t))
	orgPath, _ := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path(), kcptesting.WithType(core.RootCluster.Path(), "organization"))

	t.Run("the master key is generated into a secret", func(t *testing.T) {
		t.Parallel()

		path, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath)
		c.createExport(t, path, "native", nil)
		export := c.eventuallyExport(t, path, "native", identityValid)

		require.NotNil(t, export.Status.Identity)
		assert.Equal(t, identity.NativeHash(export.Status.Identity.Anchor), export.Status.IdentityHash, "the hash is the digest of the master public key")
		assert.NotNil(t, export.Status.Identity.PossessionProof)
		assert.Empty(t, export.Status.Identity.Chain)
		assert.Nil(t, export.Status.Identity.Current)
		assert.True(t, conditions.IsTrue(export, identityv1alpha1.IdentityAnchorVerified))

		require.NotNil(t, export.Spec.Identity)
		require.Equal(t, secretRef("native"), export.Spec.Identity.SecretRef)
		secret, err := c.kube.Cluster(path).CoreV1().Secrets(secretNamespace).Get(t.Context(), "native", metav1.GetOptions{})
		require.NoError(t, err)
		assert.Contains(t, secret.Data, identity.SecretKeyMaster)
		assert.NotContains(t, secret.Data, apisv1alpha1.SecretKeyAPIExportIdentity, "a native identity has no legacy key")

		master, err := identity.ReadKey(secret, identity.SecretKeyMaster)
		require.NoError(t, err)
		assert.Equal(t, []byte(identity.PublicKey(master)), export.Status.Identity.Anchor)
	})

	t.Run("with a master key kept outside no secret is created", func(t *testing.T) {
		t.Parallel()

		path, workspace := kcptesting.NewWorkspaceFixture(t, server, orgPath)
		// Validation rules decode bytes with the URL alphabet of base64 and fail on + and /.
		// A key with those characters makes sure no rule reads a key.
		var master ed25519.PrivateKey
		var public ed25519.PublicKey
		for !strings.ContainsAny(base64.StdEncoding.EncodeToString(public), "+/") {
			var err error
			master, err = identity.GenerateMasterKey()
			require.NoError(t, err)
			public = identity.PublicKey(master)
		}

		c.createExport(t, path, "outside", &apisv1alpha2.Identity{
			HolderSpec: identityv1alpha1.HolderSpec{MasterKey: public},
		})
		export := c.eventuallyExport(t, path, "outside", identityIs(corev1.ConditionFalse, identityv1alpha1.IdentityNotMemberReason))

		hash := identity.NativeHash(public)
		assert.Equal(t, hash, export.Status.IdentityHash)
		assert.Nil(t, export.Spec.Identity.SecretRef)
		_, err := c.kube.Cluster(path).CoreV1().Secrets(secretNamespace).Get(t.Context(), "outside", metav1.GetOptions{})
		assert.True(t, apierrors.IsNotFound(err), "no secret is created for a master key kept outside: %v", err)

		proof, err := identity.SignPossession(master, hash, identity.HolderReference{
			Group:    "apis.kcp.io",
			Resource: "apiexports",
			Cluster:  workspace.Spec.Cluster,
			Name:     "outside",
		})
		require.NoError(t, err)
		patch, err := json.Marshal(map[string]any{
			"spec": map[string]any{
				"identity": map[string]any{
					"possessionProof": identity.PossessionProofToAPI(proof),
				},
			},
		})
		require.NoError(t, err)
		c.patchExport(t, path, "outside", string(patch))

		export = c.eventuallyExport(t, path, "outside", identityValid)
		assert.NotNil(t, export.Status.Identity.PossessionProof, "the proof signed outside is stored")
		_, err = c.kube.Cluster(path).CoreV1().Secrets(secretNamespace).Get(t.Context(), "outside", metav1.GetOptions{})
		assert.True(t, apierrors.IsNotFound(err), "the controller has no key and creates none: %v", err)
	})

	t.Run("hash and master key cannot be changed", func(t *testing.T) {
		t.Parallel()

		path, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath)
		c.createExport(t, path, "native", nil)
		export := c.eventuallyExport(t, path, "native", identityValid)

		_, err := c.kcp.Cluster(path).ApisV1alpha2().APIExports().Patch(t.Context(), "native", "application/merge-patch+json",
			[]byte(`{"spec":{"identity":{"hash":"`+export.Status.IdentityHash+`"}}}`), metav1.PatchOptions{})
		require.Error(t, err, "an export with an identity of its own cannot join another one later")
		assert.Contains(t, err.Error(), "hash is immutable")
	})
}
