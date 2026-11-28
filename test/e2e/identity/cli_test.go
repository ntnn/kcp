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
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	"github.com/kcp-dev/sdk/apis/core"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	"github.com/kcp-dev/sdk/identity"
	kcptesting "github.com/kcp-dev/sdk/testing"
	kcptestinghelpers "github.com/kcp-dev/sdk/testing/helpers"
	kcptestingserver "github.com/kcp-dev/sdk/testing/server"

	"github.com/kcp-dev/kcp/test/e2e/framework"
)

// cli runs the identity commands of the kubectl-kcp plugin as the admin of the server.
type cli struct {
	t      *testing.T
	server kcptestingserver.RunningServer
	binary string
}

// newCLI returns a cli for the plugin that make build-e2e puts into the bin directory of the repository.
func newCLI(t *testing.T, server kcptestingserver.RunningServer) cli {
	t.Helper()

	repo, err := kcptestinghelpers.RepositoryDir()
	require.NoError(t, err)
	binary := filepath.Join(repo, "bin", "kubectl-kcp")
	_, err = os.Stat(binary)
	require.NoError(t, err, "kubectl-kcp is not built: run make build-e2e")
	return cli{t: t, server: server, binary: binary}
}

// run runs kubectl-kcp identity with the arguments in the workspace. It returns stdout, stderr and the error of the process.
func (c cli) run(path logicalcluster.Path, args ...string) (string, string, error) {
	c.t.Helper()

	kubeconfig := framework.WriteWorkspaceKubeconfig(c.t, c.server, path, c.t.TempDir())
	cmd := exec.CommandContext(c.t.Context(), c.binary, append([]string{"identity"}, args...)...)
	cmd.Env = append(os.Environ(), "KUBECONFIG="+kubeconfig)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	c.t.Logf("kubectl-kcp identity %v in %s:\n%s%s", args, path, stdout.String(), stderr.String())
	return stdout.String(), stderr.String(), err
}

// mustRun runs kubectl-kcp identity with the arguments in the workspace and returns stdout.
func (c cli) mustRun(path logicalcluster.Path, args ...string) string {
	c.t.Helper()

	stdout, stderr, err := c.run(path, args...)
	require.NoError(c.t, err, "kubectl-kcp identity %v: %s", args, stderr)
	return stdout
}

// publicKeyLine is the line keygen prints the public key in.
var publicKeyLine = regexp.MustCompile(`(?m)^Public key:\s+(\S+)$`)

// keygen generates a key with the plugin. It returns the file of the private key and the public key.
func (c cli) keygen() (string, ed25519.PublicKey) {
	c.t.Helper()

	keyFile := filepath.Join(c.t.TempDir(), "key.pem")
	stdout := c.mustRun(core.RootCluster.Path(), "keygen", "--out", keyFile)
	match := publicKeyLine.FindStringSubmatch(stdout)
	require.Len(c.t, match, 2, "keygen prints the public key")

	encoded, err := os.ReadFile(keyFile)
	require.NoError(c.t, err)
	key, err := identity.ParsePrivateKeyPEM(encoded)
	require.NoError(c.t, err)
	public := identity.PublicKey(key)
	require.Equal(c.t, match[1], base64.StdEncoding.EncodeToString(public), "the printed public key belongs to the private key in the file")
	return keyFile, public
}

// writePrivateKey writes the private key to a file as the plugin reads it and returns its path.
func writePrivateKey(t *testing.T, key ed25519.PrivateKey) string {
	t.Helper()

	encoded, err := identity.EncodePrivateKeyPEM(key)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.WriteFile(path, encoded, 0o600))
	return path
}

// F14: the master key of an identity is kept outside of kcp. Everything is signed with the CLI;
// the controller stores what verifies and never signs.
func TestMasterKeyOutsideOfKcp(t *testing.T) {
	t.Parallel()
	framework.Suite(t, framework.ParallelSuite)

	server := kcptesting.SharedKcpServer(t)
	cfg := server.BaseConfig(t)
	c := newClients(t, cfg)
	plugin := newCLI(t, server)
	group := framework.UniqueGroup(".outside.identity.dev")

	orgPath, _ := kcptesting.NewWorkspaceFixture(t, server, core.RootCluster.Path(), kcptesting.WithType(core.RootCluster.Path(), "organization"))
	ownerPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	namedPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath)
	consumerPath, _ := kcptesting.NewWorkspaceFixture(t, server, orgPath)

	t.Log("The owner generates a master key and creates an APIExport with its public key")
	keyFile, masterKey := plugin.keygen()
	identityHash := identity.NativeHash(masterKey)
	c.createSheriffsExport(t, ownerPath, group, &apisv1alpha2.Identity{
		HolderSpec: identityv1alpha1.HolderSpec{MasterKey: masterKey},
	})
	unsigned := c.eventuallyExport(t, ownerPath, group, identityIs(corev1.ConditionFalse, identityv1alpha1.IdentityNotMemberReason))
	assert.Equal(t, identityHash, unsigned.Status.IdentityHash)
	assert.Nil(t, unsigned.Spec.Identity.SecretRef, "no secret is made for a master key that is outside of kcp")

	t.Log("A second APIExport joins the identity by hash")
	c.createSheriffsExport(t, namedPath, group, &apisv1alpha2.Identity{
		HolderSpec: identityv1alpha1.HolderSpec{Hash: identityHash},
	})
	c.eventuallyExport(t, namedPath, group, identityIs(corev1.ConditionFalse, identityv1alpha1.IdentityNotMemberReason))

	t.Log("The owner signs with the CLI: its APIExport has the key, the second one is named by its workspace path")
	plugin.mustRun(ownerPath, "sign", "apiexport", group, "--key", keyFile, "--member", namedPath.String()+"/"+group)
	owner := c.eventuallyExport(t, ownerPath, group, identityValid)
	require.NotNil(t, owner.Status.Identity.PossessionProof)
	require.NotNil(t, owner.Status.Identity.Current)
	assert.Equal(t, int64(1), owner.Status.Identity.Current.Generation)
	c.eventuallyExport(t, namedPath, group, identityValid)
	_, err := c.kube.Cluster(ownerPath).CoreV1().Secrets(secretNamespace).Get(t.Context(), group, metav1.GetOptions{})
	assert.True(t, apierrors.IsNotFound(err), "the controller has no key to sign with: %v", err)

	c.bind(t, namedPath, group, consumerPath)
	c.eventuallyBinding(t, consumerPath, group, bound)

	shown := plugin.mustRun(ownerPath, "show", "apiexport", group)
	assert.Regexp(t, `Verified:\s+yes`, shown)
	assert.Regexp(t, `Generation:\s+1`, shown)
	assert.Contains(t, shown, "member, it proves that it has the master key")
	shown = plugin.mustRun(namedPath, "show", "apiexport", group)
	assert.Contains(t, shown, "member, named by the statement in force")

	t.Log("The owner signs again without the second APIExport: it is revoked")
	plugin.mustRun(ownerPath, "sign", "apiexport", group, "--key", keyFile)
	c.eventuallyExport(t, namedPath, group, identityIs(corev1.ConditionFalse, identityv1alpha1.IdentityNotMemberReason))
	c.eventuallyBinding(t, consumerPath, group, notServed)
	c.eventuallyExport(t, ownerPath, group, func(export *apisv1alpha2.APIExport) (bool, string) {
		if ok, reason := identityValid(export); !ok {
			return false, reason
		}
		// The CLI signs the generation after the one the holder publishes.
		return export.Status.Identity.Current != nil && export.Status.Identity.Current.Generation == 2, "the second statement is not stored yet"
	})

	t.Log("A key of someone else signs nothing for this identity")
	strangerFile, _ := plugin.keygen()
	_, stderr, err := plugin.run(ownerPath, "sign", "apiexport", group, "--key", strangerFile, "--member", namedPath.String()+"/"+group)
	require.Error(t, err)
	assert.Contains(t, stderr, "not the current master key")

	t.Log("The owner moves the identity to another master key with the CLI")
	nextFile, nextKey := plugin.keygen()
	plugin.mustRun(ownerPath, "sign", "apiexport", group, "--key", keyFile, "--next-key", nextFile)
	moved := c.eventuallyExport(t, ownerPath, group, func(export *apisv1alpha2.APIExport) (bool, string) {
		if ok, reason := identityValid(export); !ok {
			return false, reason
		}
		return len(export.Status.Identity.Chain) == 1, "the transition is not stored yet"
	})
	assert.Equal(t, identityHash, moved.Status.IdentityHash, "the identity hash does not change with the master key")
	assert.Equal(t, []byte(nextKey), moved.Status.Identity.Chain[0].NextMasterKey)

	t.Log("The superseded key signs nothing any more, the next key does")
	_, stderr, err = plugin.run(ownerPath, "sign", "apiexport", group, "--key", keyFile)
	require.Error(t, err)
	assert.Contains(t, stderr, "not the current master key")
	plugin.mustRun(ownerPath, "sign", "apiexport", group, "--key", nextFile, "--member", namedPath.String()+"/"+group)
	c.eventuallyExport(t, namedPath, group, identityValid)
	c.eventuallyBinding(t, consumerPath, group, bound)
}
