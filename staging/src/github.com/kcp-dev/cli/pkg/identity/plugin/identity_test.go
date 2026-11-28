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
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/cli-runtime/pkg/genericclioptions"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/sdk/identity"
)

// workspaces are the objects of the workspaces a test works with, by workspace path.
// The empty path is the current workspace.
type workspaces map[string]dynamic.Interface

func newWorkspace(t *testing.T, objects ...runtime.Object) dynamic.Interface {
	t.Helper()
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		holderResources["apiexports"]:             "APIExportList",
		holderResources["clustercachedresources"]: "ClusterCachedResourceList",
		secretsResource:                           "SecretList",
	}, objects...)
}

func (w workspaces) clientFor(workspace logicalcluster.Path) (dynamic.Interface, error) {
	return w[workspace.String()], nil
}

func toUnstructured(t *testing.T, object any) *unstructured.Unstructured {
	t.Helper()
	data, err := json.Marshal(object)
	require.NoError(t, err)
	result := &unstructured.Unstructured{}
	require.NoError(t, result.UnmarshalJSON(data))
	return result
}

// newExport returns an APIExport in the logical cluster. mutate changes it.
func newExport(t *testing.T, cluster, name string, mutate func(*apisv1alpha2.APIExport)) *unstructured.Unstructured {
	t.Helper()
	export := &apisv1alpha2.APIExport{
		TypeMeta: metav1.TypeMeta{APIVersion: apisv1alpha2.SchemeGroupVersion.String(), Kind: "APIExport"},
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Annotations: map[string]string{logicalcluster.AnnotationKey: cluster},
		},
		Spec: apisv1alpha2.APIExportSpec{Identity: &apisv1alpha2.Identity{
			SecretRef: &corev1.SecretReference{Namespace: "kcp-system", Name: name},
		}},
	}
	if mutate != nil {
		mutate(export)
	}
	return toUnstructured(t, export)
}

func exportReference(cluster, name string) identity.HolderReference {
	return identity.HolderReference{Group: "apis.kcp.io", Resource: "apiexports", Cluster: cluster, Name: name}
}

// newInception returns the inception event of an identity with the members and its hash.
func newInception(t *testing.T, members ...identity.HolderReference) (identity.Event, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	next, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	event, err := identity.Sign(identity.Event{Inception: &identity.Inception{
		Version:        identity.FormatVersion,
		Algorithm:      identity.AlgorithmEd25519SHA256,
		PublicKey:      public,
		NextKeyDigests: []string{identity.KeyDigest(next)},
		Members:        members,
	}}, private)
	require.NoError(t, err)
	hash, err := identity.Digest(event)
	require.NoError(t, err)
	return event, hash
}

func newKeyDigest(t *testing.T) string {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return identity.KeyDigest(public)
}

// withIdentity sets the status of an APIExport that serves the identity.
func withIdentity(hash, successorKeyDigest string, events ...identity.Event) func(*apisv1alpha2.APIExport) {
	return func(export *apisv1alpha2.APIExport) {
		export.Status.IdentityHash = hash
		export.Status.Identity = &identityv1alpha1.HolderStatus{
			Log:                identity.EventsToAPI(events),
			SuccessorKeyDigest: successorKeyDigest,
		}
	}
}

func conditionOf(conditionType, status, reason string) conditionsv1alpha1.Condition {
	return conditionsv1alpha1.Condition{
		Type:   conditionsv1alpha1.ConditionType(conditionType),
		Status: corev1.ConditionStatus(status),
		Reason: reason,
	}
}

func newHolderOptions(name string, clients workspaces) (*HolderOptions, *bytes.Buffer) {
	out := &bytes.Buffer{}
	opts := NewHolderOptions(genericclioptions.IOStreams{Out: out, ErrOut: out})
	opts.Name = name
	opts.clientFor = clients.clientFor
	return opts, out
}

// newPlatform creates a platform log in a directory of the test.
func newPlatform(t *testing.T) PlatformOptions {
	t.Helper()
	dir := t.TempDir()
	opts := PlatformOptions{LogFile: filepath.Join(dir, "log.json"), KeyFile: filepath.Join(dir, "key")}
	require.NoError(t, opts.Validate())
	require.NoError(t, opts.init())
	return opts
}

func (o *PlatformOptions) platform(t *testing.T) identity.Platform {
	t.Helper()
	log, err := readPlatformLog(o.LogFile)
	require.NoError(t, err)
	platform, err := identity.VerifyPlatform(log)
	require.NoError(t, err)
	return platform
}

func getExport(t *testing.T, client dynamic.Interface, name string) *apisv1alpha2.APIExport {
	t.Helper()
	object, err := client.Resource(holderResources["apiexports"]).Get(t.Context(), name, metav1.GetOptions{})
	require.NoError(t, err)
	export := &apisv1alpha2.APIExport{}
	require.NoError(t, runtime.DefaultUnstructuredConverter.FromUnstructured(object.Object, export))
	return export
}

func TestPlatform(t *testing.T) {
	t.Parallel()

	opts := newPlatform(t)
	require.Error(t, opts.init(), "an existing platform log is not replaced")
	info, err := os.Stat(opts.KeyFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(privateFileMode), info.Mode().Perm())

	_, hash := newInception(t)
	inception, _ := newInception(t)
	seal, err := identity.CertificationSeal(hash, inception)
	require.NoError(t, err)

	first, err := os.ReadFile(opts.KeyFile)
	require.NoError(t, err)
	position, err := opts.seal(seal)
	require.NoError(t, err)
	assert.Equal(t, int64(1), position)
	second, err := os.ReadFile(opts.KeyFile)
	require.NoError(t, err)
	assert.NotEqual(t, first, second, "the key is replaced with every event")
	assert.Equal(t, int64(1), opts.platform(t).Sequence)

	// A run that stopped after the log was written left the key in the pending file.
	require.NoError(t, os.WriteFile(opts.KeyFile+pendingSuffix, second, privateFileMode)) //nolint:gosec // The path is in t.TempDir.
	require.NoError(t, os.WriteFile(opts.KeyFile, first, privateFileMode))                //nolint:gosec // The path is in t.TempDir.
	position, err = opts.seal(seal)
	require.NoError(t, err)
	assert.Equal(t, int64(2), position)
	_, err = os.Stat(opts.KeyFile + pendingSuffix)
	require.ErrorIs(t, err, os.ErrNotExist)

	// S14: a used key signs nothing more.
	require.NoError(t, os.WriteFile(opts.KeyFile, first, privateFileMode)) //nolint:gosec // The path is in t.TempDir.
	_, err = opts.seal(seal)
	require.ErrorIs(t, err, identity.ErrPlatformKey)
	assert.Equal(t, int64(2), opts.platform(t).Sequence, "the log is unchanged")

	require.NoError(t, os.WriteFile(opts.KeyFile, []byte("no key"), privateFileMode))
	_, err = opts.seal(seal)
	require.Error(t, err)
}

func TestHandover(t *testing.T) {
	t.Parallel()

	old, successor := exportReference("old", "widgets"), exportReference("new", "widgets")
	inception, hash := newInception(t, old, successor)
	successorKey := newKeyDigest(t)
	_, otherHash := newInception(t, successor)

	cases := map[string]struct {
		successor     *unstructured.Unstructured
		successorName string
		wantErr       string
	}{
		"the successor key is read from the workspace of the successor": {
			successor: newExport(t, "new", "widgets", withIdentity(hash, successorKey, inception)),
		},
		"a successor with another name": {
			successor:     newExport(t, "new", "gadgets", withIdentity(hash, successorKey, inception)),
			successorName: "gadgets",
		},
		"no successor": {
			wantErr: "not found",
		},
		"a successor of another identity": {
			successor: newExport(t, "new", "widgets", withIdentity(otherHash, successorKey)),
			wantErr:   "is no member of identity",
		},
		"a successor without a key": {
			successor: newExport(t, "new", "widgets", withIdentity(hash, "", inception)),
			wantErr:   "has not published a successor key",
		},
		"the object itself": {
			successor: newExport(t, "old", "widgets", withIdentity(hash, successorKey, inception)),
			wantErr:   "is the object that hands over",
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			current := newWorkspace(t, newExport(t, "old", "widgets", withIdentity(hash, newKeyDigest(t), inception)))
			target := newWorkspace(t)
			if cas.successor != nil {
				target = newWorkspace(t, cas.successor)
			}
			holderOpts, out := newHolderOptions("widgets", workspaces{"": current, "root:new-home": target})
			opts := &HandoverOptions{
				HolderOptions:      holderOpts,
				SuccessorWorkspace: "root:new-home",
				SuccessorName:      cas.successorName,
			}
			require.NoError(t, opts.Validate())

			err := opts.Run(t.Context())
			export := getExport(t, current, "widgets")
			if cas.wantErr != "" {
				require.ErrorContains(t, err, cas.wantErr)
				assert.Nil(t, export.Spec.Identity.Successor)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, export.Spec.Identity.Successor)
			assert.Equal(t, successorKey, export.Spec.Identity.Successor.KeyDigest)
			assert.Equal(t, identityv1alpha1.HolderReference{
				Group:    "apis.kcp.io",
				Resource: "apiexports",
				Cluster:  "new",
				Name:     cas.successor.GetName(),
			}, export.Spec.Identity.Successor.Holder)
			assert.NotNil(t, export.Spec.Identity.SecretRef, "the rest of spec.identity is kept")
			assert.Contains(t, out.String(), successorKey)
		})
	}
}

func TestHandoverOptions_Validate(t *testing.T) {
	t.Parallel()

	holderOpts, _ := newHolderOptions("widgets", nil)
	require.Error(t, (&HandoverOptions{HolderOptions: holderOpts}).Validate())
	require.Error(t, (&HandoverOptions{HolderOptions: holderOpts, SuccessorWorkspace: "Not:Valid"}).Validate())

	holderOpts.Resource = "secrets"
	require.Error(t, (&HandoverOptions{HolderOptions: holderOpts, SuccessorWorkspace: "root:new"}).Validate())
	holderOpts.Resource = "clustercachedresources"
	holderOpts.Name = ""
	require.Error(t, (&HandoverOptions{HolderOptions: holderOpts, SuccessorWorkspace: "root:new"}).Validate())
}

// publishKey does what the controller of a holder does when it is asked to replace
// the successor key with the digest discarded: it publishes the digest replacement.
func publishKey(t *testing.T, client dynamic.Interface, name, discarded, replacement string) {
	t.Helper()
	resource := client.Resource(holderResources["apiexports"])
	for t.Context().Err() == nil {
		object, err := resource.Get(t.Context(), name, metav1.GetOptions{})
		if err == nil && object.GetAnnotations()[identityv1alpha1.ReplaceSuccessorKeyAnnotation] == discarded {
			_ = unstructured.SetNestedField(object.Object, replacement, "status", "identity", "successorKeyDigest")
			_, _ = resource.Update(t.Context(), object, metav1.UpdateOptions{})
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// F14 through the CLI: the recovery event the command writes and seals restores a forked identity.
func TestRecover(t *testing.T) {
	t.Parallel()

	first, second := exportReference("provider", "widgets"), exportReference("other", "widgets")
	inception, hash := newInception(t, first, second)
	spare := newKeyDigest(t)
	platform := newPlatform(t)

	current := newWorkspace(t, newExport(t, "provider", "widgets", func(export *apisv1alpha2.APIExport) {
		withIdentity(hash, spare, inception)(export)
		export.Spec.Identity.Members = []identityv1alpha1.HolderReference{identity.ReferenceToAPI(second)}
	}))
	holderOpts, out := newHolderOptions("widgets", workspaces{"": current})
	opts := &SealOptions{HolderOptions: holderOpts, PlatformOptions: platform, KeyTimeout: time.Minute}
	require.NoError(t, opts.Validate())

	fresh := newKeyDigest(t)
	go publishKey(t, current, "widgets", spare, fresh)
	require.NoError(t, opts.Recover(t.Context()))

	export := getExport(t, current, "widgets")
	require.Len(t, export.Spec.Identity.Recovery, 1)
	recovery := identity.EventsFromAPI(export.Spec.Identity.Recovery)[0]

	_, err := identity.Verify(hash, identity.Log{Events: []identity.Event{inception, recovery}}, identity.Platform{})
	require.Error(t, err, "S13: the recovery event is nothing without its seal")
	state, err := identity.Verify(hash, identity.Log{Events: []identity.Event{inception, recovery}}, platform.platform(t))
	require.NoError(t, err)
	assert.True(t, state.Valid())
	assert.Equal(t, int64(1), state.Sequence)
	assert.Equal(t, []identity.HolderReference{first, second}, state.Members,
		"the holder is the first member, the members of its spec follow")
	assert.Equal(t, []string{fresh}, state.NextKeyDigests,
		"S26: the recovery commits to a key the holder generated for it, not to one a copy of the secret has")
	assert.Contains(t, out.String(), platform.LogFile)

	cases := map[string]struct {
		mutate  func(*apisv1alpha2.APIExport)
		wantErr string
	}{
		"no log": {
			mutate:  withIdentity(hash, spare),
			wantErr: "stores no log",
		},
		"no key to commit to": {
			mutate:  withIdentity(hash, "", inception),
			wantErr: "has not published a key",
		},
		"the key is not replaced": {
			mutate:  withIdentity(hash, spare, inception),
			wantErr: "did not publish a new successor key",
		},
	}
	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			platform := newPlatform(t)
			current := newWorkspace(t, newExport(t, "provider", "widgets", cas.mutate))
			holderOpts, _ := newHolderOptions("widgets", workspaces{"": current})
			opts := &SealOptions{HolderOptions: holderOpts, PlatformOptions: platform, KeyTimeout: time.Second}
			require.ErrorContains(t, opts.Recover(t.Context()), cas.wantErr)
			assert.Zero(t, platform.platform(t).Sequence, "nothing is sealed")
			assert.Empty(t, getExport(t, current, "widgets").Spec.Identity.Recovery)
		})
	}
}

// A3 through the CLI: an object that joins an identity and stores no log of it is
// recovered to with the log of another object, and gets the chain with the recovery.
func TestRecover_logFromAnotherObject(t *testing.T) {
	t.Parallel()

	gone, restored, fresh := exportReference("provider", "widgets"), exportReference("member", "widgets"), exportReference("new", "widgets")
	inception, hash := newInception(t, gone, restored)
	tampered := inception
	tampered.Signature = bytes.Repeat([]byte{1}, ed25519.SignatureSize)
	_, otherHash := newInception(t, restored)

	cases := map[string]struct {
		source  *unstructured.Unstructured
		wantErr string
	}{
		"the log of another object": {
			source: newExport(t, "member", "widgets", withIdentity(hash, "", inception)),
		},
		"no such object": {
			wantErr: "not found",
		},
		"an object of another identity": {
			source:  newExport(t, "member", "widgets", withIdentity(otherHash, "", inception)),
			wantErr: "has identity",
		},
		"a log that does not verify": {
			source:  newExport(t, "member", "widgets", withIdentity(hash, "", tampered)),
			wantErr: "does not verify",
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			platform := newPlatform(t)
			spare, next := newKeyDigest(t), newKeyDigest(t)
			current := newWorkspace(t, newExport(t, "new", "widgets", func(export *apisv1alpha2.APIExport) {
				export.Spec.Identity.Hash = hash
				// A holder that is no member publishes a key and nothing else.
				export.Status.Identity = &identityv1alpha1.HolderStatus{SuccessorKeyDigest: spare}
				// The controller of the holder answers the request for a new key at once.
				export.Annotations[identityv1alpha1.ReplaceSuccessorKeyAnnotation] = spare
			}))
			source := newWorkspace(t)
			if cas.source != nil {
				source = newWorkspace(t, cas.source)
			}
			holderOpts, _ := newHolderOptions("widgets", workspaces{"": current, "root:member": source})
			opts := &SealOptions{HolderOptions: holderOpts, PlatformOptions: platform, KeyTimeout: time.Minute, LogWorkspace: "root:member"}
			go publishKey(t, current, "widgets", spare, next)

			err := opts.Recover(t.Context())
			export := getExport(t, current, "widgets")
			if cas.wantErr != "" {
				require.ErrorContains(t, err, cas.wantErr)
				assert.Empty(t, export.Spec.Identity.Recovery)
				assert.Zero(t, platform.platform(t).Sequence, "nothing is sealed")
				return
			}
			require.NoError(t, err)

			intake := identity.EventsFromAPI(export.Spec.Identity.Recovery)
			require.Len(t, intake, 2, "the chain comes with the recovery event")
			state, err := identity.Verify(hash, identity.Log{Events: intake}, platform.platform(t))
			require.NoError(t, err)
			assert.Equal(t, []identity.HolderReference{fresh}, state.Members, "the object the log came from is no member any more")
			assert.Equal(t, []string{next}, state.NextKeyDigests)
		})
	}
}

// F16 through the CLI: the certification the command seals ties a legacy hash to its log.
func TestCertify(t *testing.T) {
	t.Parallel()

	key := []byte("the key of a legacy identity")
	secret := &corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Namespace: "kcp-system", Name: "widgets"},
		Data:       map[string][]byte{"key": key},
	}
	hash, err := identity.IdentityHash(secret)
	require.NoError(t, err)
	inception, err := identity.LegacyInception(key)
	require.NoError(t, err)
	foreign, _ := newInception(t)
	native := secret.DeepCopy()
	native.Data = map[string][]byte{"identity-inception": []byte("{}")}
	other := secret.DeepCopy()
	other.Data["key"] = []byte("another key")

	cases := map[string]struct {
		secret  *corev1.Secret
		log     []identity.Event
		wantErr string
	}{
		"a legacy identity with its derived log": {
			secret: secret,
			log:    []identity.Event{inception},
		},
		"a legacy identity without a log yet": {
			secret: secret,
		},
		"no secret": {
			wantErr: "not found",
		},
		"a native identity": {
			secret:  native,
			wantErr: "only a legacy identity is certified",
		},
		// S3, A4: the hash in a status is a claim, the key proves it.
		"a key with another hash": {
			secret:  other,
			wantErr: "has hash",
		},
		// A9: a log from another inception event is not what gets certified.
		"a log that starts with another inception event": {
			secret:  secret,
			log:     []identity.Event{foreign},
			wantErr: "does not start with the inception event of its key",
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			platform := newPlatform(t)
			objects := []runtime.Object{newExport(t, "provider", "widgets", withIdentity(hash, "", cas.log...))}
			if cas.secret != nil {
				objects = append(objects, toUnstructured(t, cas.secret))
			}
			holderOpts, _ := newHolderOptions("widgets", workspaces{"": newWorkspace(t, objects...)})
			opts := &SealOptions{HolderOptions: holderOpts, PlatformOptions: platform}
			require.NoError(t, opts.Validate())

			err := opts.Certify(t.Context())
			if cas.wantErr != "" {
				require.ErrorContains(t, err, cas.wantErr)
				assert.Zero(t, platform.platform(t).Sequence, "nothing is sealed")
				return
			}
			require.NoError(t, err)

			state, err := identity.Verify(hash, identity.Log{Events: []identity.Event{inception}}, identity.Platform{})
			require.NoError(t, err)
			assert.Equal(t, identity.KindUnverified, state.Kind)
			state, err = identity.Verify(hash, identity.Log{Events: []identity.Event{inception}}, platform.platform(t))
			require.NoError(t, err)
			assert.Equal(t, identity.KindCertified, state.Kind)
		})
	}
}

func TestGet(t *testing.T) {
	t.Parallel()

	reference := exportReference("provider", "widgets")
	inception, hash := newInception(t, reference)
	spare := newKeyDigest(t)
	tampered := inception
	tampered.Signature = bytes.Repeat([]byte{1}, ed25519.SignatureSize)

	// A legacy identity names no member: its holders are members through the key of its secret.
	sharedInception, err := identity.LegacyInception([]byte("a legacy key"))
	require.NoError(t, err)
	legacyKeys, err := identity.DeriveLegacy([]byte("a legacy key"))
	require.NoError(t, err)
	sharedHash := "legacy"
	proof, err := identity.SignSharedMember(sharedHash, reference, legacyKeys.SharedMember)
	require.NoError(t, err)
	foreignProof, err := identity.SignSharedMember(sharedHash, exportReference("other", "widgets"), legacyKeys.SharedMember)
	require.NoError(t, err)

	cases := map[string]struct {
		mutate   func(*apisv1alpha2.APIExport)
		expected []string
	}{
		"a native identity": {
			mutate: func(export *apisv1alpha2.APIExport) {
				withIdentity(hash, spare, inception)(export)
				export.Status.Conditions = append(export.Status.Conditions,
					conditionOf("IdentityValid", "True", ""), conditionOf("VirtualWorkspaceURLsReady", "True", ""))
			},
			expected: []string{
				hash, "1 events, verifies, valid", "Native", "apiexports.apis.kcp.io provider|widgets",
				"yes, named in the log", spare, "IdentityValid:",
			},
		},
		"a log that does not verify is reported, whatever the conditions say": {
			mutate: func(export *apisv1alpha2.APIExport) {
				withIdentity(hash, "", tampered)(export)
				export.Status.Conditions = append(export.Status.Conditions, conditionOf("IdentityValid", "True", ""))
			},
			expected: []string{"does not verify"},
		},
		"a member through the shared secret": {
			mutate: func(export *apisv1alpha2.APIExport) {
				withIdentity(sharedHash, "", sharedInception)(export)
				export.Status.Identity.SharedMemberProof = &identityv1alpha1.SharedMemberProof{Signature: proof.Signature}
			},
			expected: []string{"yes, through the shared secret"},
		},
		"a shared member proof made for another holder": {
			mutate: func(export *apisv1alpha2.APIExport) {
				withIdentity(sharedHash, "", sharedInception)(export)
				export.Status.Identity.SharedMemberProof = &identityv1alpha1.SharedMemberProof{Signature: foreignProof.Signature}
			},
			expected: []string{"Member of it:", "no\n"},
		},
		"an identity without a log": {
			mutate:   withIdentity(hash, ""),
			expected: []string{"the identity has no key event log"},
		},
		"no identity": {
			expected: []string{"the holder has no identity"},
		},
	}

	for title, cas := range cases {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			holderOpts, out := newHolderOptions("widgets", workspaces{"": newWorkspace(t, newExport(t, "provider", "widgets", cas.mutate))})
			require.NoError(t, (&GetOptions{HolderOptions: holderOpts}).Run(t.Context()))
			for _, expected := range cas.expected {
				assert.Contains(t, out.String(), expected)
			}
			assert.NotContains(t, out.String(), "VirtualWorkspaceURLsReady")
		})
	}
}
