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
	"crypto/ed25519"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/kcp-dev/logicalcluster/v3"
	apisv1alpha1 "github.com/kcp-dev/sdk/apis/apis/v1alpha1"
	apisv1alpha2 "github.com/kcp-dev/sdk/apis/apis/v1alpha2"
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
	conditionsv1alpha1 "github.com/kcp-dev/sdk/apis/third_party/conditions/apis/conditions/v1alpha1"
	"github.com/kcp-dev/sdk/identity"
)

// sign runs the sign command on the APIExport of the owner workspace.
func (w *world) sign(configure func(*SignOptions)) error {
	w.t.Helper()

	o := &SignOptions{holderOptions: w.options(ownerCluster)}
	configure(o)
	if err := o.Complete([]string{"apiexport", exportName}); err != nil {
		return err
	}
	if err := o.Validate(); err != nil {
		return err
	}
	return o.Run(w.t.Context())
}

// requireVerifies requires that what spec.identity of the export holds verifies as the state of its identity,
// and returns that state.
func requireVerifies(t *testing.T, export *apisv1alpha2.APIExport, platformKeys ...ed25519.PublicKey) identity.State {
	t.Helper()

	published := publish(t, export)
	state, err := identity.Verify(published.Status.IdentityHash, identity.RecordFromAPI(published.Status.Identity), platformKeys)
	require.NoError(t, err)
	require.True(t, state.Valid())
	return state
}

// F14: statement and possession proof of a master key that is kept outside of kcp.
func TestSign(t *testing.T) {
	t.Parallel()

	master := newKey(t)

	t.Run("first statement names the members and proves possession", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t, []runtime.Object{outsideExport(ownerCluster, master)})
		require.NoError(t, w.sign(func(o *SignOptions) {
			o.KeyFile = writeKey(t, master)
			o.Members = []string{otherCluster + "/" + exportName}
		}))

		export := w.export(ownerCluster)
		state := requireVerifies(t, export)
		assert.Equal(t, int64(1), state.Generation)
		assert.Equal(t, []identity.HolderReference{reference(otherCluster)}, state.Members)
		require.NotNil(t, export.Spec.Identity.PossessionProof)
		assert.True(t, identity.VerifyPossession(state, reference(ownerCluster), identity.PossessionProofFromAPI(*export.Spec.Identity.PossessionProof)))
		assert.Contains(t, w.out.String(), "Signed generation 1")
	})

	t.Run("next statement replaces the members of the one before", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t, []runtime.Object{outsideExport(ownerCluster, master)})
		require.NoError(t, w.sign(func(o *SignOptions) {
			o.KeyFile = writeKey(t, master)
			o.Members = []string{otherCluster + "/" + exportName}
		}))
		_, err := w.kcp.Cluster(logicalcluster.NewPath(ownerCluster)).ApisV1alpha2().APIExports().Update(t.Context(), publish(t, w.export(ownerCluster)), metav1.UpdateOptions{})
		require.NoError(t, err)

		require.NoError(t, w.sign(func(o *SignOptions) {
			o.KeyFile = writeKey(t, master)
		}))
		state := requireVerifies(t, w.export(ownerCluster))
		assert.Equal(t, int64(2), state.Generation)
		assert.Empty(t, state.Members, "a statement without members must not keep the members of the one before")
	})

	t.Run("transition to the next key", func(t *testing.T) {
		t.Parallel()

		next := newKey(t)
		w := newWorld(t, []runtime.Object{outsideExport(ownerCluster, master)})
		require.NoError(t, w.sign(func(o *SignOptions) {
			o.KeyFile = writeKey(t, master)
			o.NextKeyFile = writeKey(t, next)
		}))

		export := w.export(ownerCluster)
		state := requireVerifies(t, export)
		assert.Equal(t, identity.PublicKey(next), state.MasterKey)
		assert.Len(t, state.Chain, 1)
		assert.True(t, identity.VerifyPossession(state, reference(ownerCluster), identity.PossessionProofFromAPI(*export.Spec.Identity.PossessionProof)),
			"after the transition the holder proves that it has the next key")

		_, err := w.kcp.Cluster(logicalcluster.NewPath(ownerCluster)).ApisV1alpha2().APIExports().Update(t.Context(), publish(t, export), metav1.UpdateOptions{})
		require.NoError(t, err)
		require.ErrorContains(t, w.sign(func(o *SignOptions) {
			o.KeyFile = writeKey(t, master)
		}), "not the current master key", "the superseded key signs nothing any more")
		require.NoError(t, w.sign(func(o *SignOptions) {
			o.KeyFile = writeKey(t, next)
		}))
		assert.Equal(t, int64(2), requireVerifies(t, w.export(ownerCluster)).Generation)
	})

	t.Run("--print writes nothing", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t, []runtime.Object{outsideExport(ownerCluster, master)})
		require.NoError(t, w.sign(func(o *SignOptions) {
			o.KeyFile = writeKey(t, master)
			o.Print = true
		}))
		assert.Nil(t, w.export(ownerCluster).Spec.Identity.Statement)
		assert.Contains(t, w.out.String(), "statement:")
		assert.Contains(t, w.out.String(), "possessionProof:")
	})

	refused := map[string]struct {
		export    *apisv1alpha2.APIExport
		configure func(*SignOptions)
		wantErr   string
	}{
		"no key": {
			export:    outsideExport(ownerCluster, master),
			configure: func(*SignOptions) {},
			wantErr:   "--key is required",
		},
		"S3: a key of another identity": {
			export:    outsideExport(ownerCluster, master),
			configure: func(o *SignOptions) { o.KeyFile = writeKey(t, newKey(t)) },
			wantErr:   "not the current master key",
		},
		"a generation that is not above the published one": {
			export: func() *apisv1alpha2.APIExport {
				export := outsideExport(ownerCluster, master)
				statement, err := identity.SignStatement(master, identity.Statement{
					Version: identity.FormatVersion, Algorithm: identity.Algorithm,
					IdentityHash: export.Status.IdentityHash, Generation: 5, MasterKey: identity.PublicKey(master),
				})
				require.NoError(t, err)
				export.Status.Identity.Current = new(identity.StatementToAPI(statement))
				return export
			}(),
			configure: func(o *SignOptions) {
				o.KeyFile = writeKey(t, master)
				o.Generation = 5
			},
			wantErr: "not above the generation 5",
		},
		"R7: an identity at the highest generation": {
			export: func() *apisv1alpha2.APIExport {
				export := outsideExport(ownerCluster, master)
				statement, err := identity.SignStatement(master, identity.Statement{
					Version: identity.FormatVersion, Algorithm: identity.Algorithm,
					IdentityHash: export.Status.IdentityHash, Generation: identity.MaxGeneration, MasterKey: identity.PublicKey(master),
				})
				require.NoError(t, err)
				export.Status.Identity.Current = new(identity.StatementToAPI(statement))
				return export
			}(),
			configure: func(o *SignOptions) { o.KeyFile = writeKey(t, master) },
			wantErr:   "highest generation",
		},
		"a holder without an identity hash": {
			export:    exportIn(ownerCluster, ""),
			configure: func(o *SignOptions) { o.KeyFile = writeKey(t, master) },
			wantErr:   "has no identity hash yet",
		},
		"a holder that publishes nothing, without a generation": {
			export:    exportIn(ownerCluster, identity.NativeHash(identity.PublicKey(master))),
			configure: func(o *SignOptions) { o.KeyFile = writeKey(t, master) },
			wantErr:   "give --generation",
		},
		"a status that does not verify": {
			export: func() *apisv1alpha2.APIExport {
				export := outsideExport(ownerCluster, master)
				export.Status.Identity.Current = &identityv1alpha1.Statement{Generation: 1, Signature: []byte("forged")}
				return export
			}(),
			configure: func(o *SignOptions) { o.KeyFile = writeKey(t, master) },
			wantErr:   "does not verify",
		},
		"a member that cannot be resolved": {
			export: outsideExport(ownerCluster, master),
			configure: func(o *SignOptions) {
				o.KeyFile = writeKey(t, master)
				o.Members = []string{"root:org:gone/" + exportName}
			},
			wantErr: "resolving workspace root:org:gone",
		},
	}
	for title, cas := range refused {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			w := newWorld(t, []runtime.Object{cas.export})
			require.ErrorContains(t, w.sign(cas.configure), cas.wantErr)
			if cas.export.Spec.Identity != nil {
				assert.Nil(t, w.export(ownerCluster).Spec.Identity.Statement, "nothing is written")
			}
		})
	}
}

func TestSuccessor(t *testing.T) {
	t.Parallel()

	const hash = "0000000000000000000000000000000000000000000000000000000000000001"
	offer := &identityv1alpha1.KeyOffer{MasterKey: []byte("0123456789abcdef0123456789abcdef"), Generation: 3, Proof: []byte("proof")}
	offering := func(workspace, identityHash string, keyOffer *identityv1alpha1.KeyOffer) *apisv1alpha2.APIExport {
		export := exportIn(workspace, identityHash)
		export.Status.Identity = &identityv1alpha1.HolderStatus{KeyOffer: keyOffer}
		return export
	}
	run := func(w *world, successor string) error {
		o := &SuccessorOptions{holderOptions: w.options(ownerCluster), Successor: successor}
		if err := o.Complete([]string{"apiexport", exportName}); err != nil {
			return err
		}
		if err := o.Validate(); err != nil {
			return err
		}
		return o.Run(t.Context())
	}

	t.Run("the offer is read in the workspace of the successor", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t, []runtime.Object{exportIn(ownerCluster, hash), offering(otherCluster, hash, offer)})
		require.NoError(t, run(w, otherCluster+":"+exportName))

		successor := w.export(ownerCluster).Spec.Identity.Successor
		require.NotNil(t, successor)
		assert.Equal(t, identity.ReferenceToAPI(reference(otherCluster)), successor.Reference)
		assert.Equal(t, *offer, successor.KeyOffer)
	})

	refused := map[string]struct {
		successor *apisv1alpha2.APIExport
		flag      string
		wantErr   string
	}{
		"no successor given":              {successor: offering(otherCluster, hash, offer), wantErr: "--successor is required"},
		"a successor that does not exist": {successor: offering(otherCluster, hash, offer), flag: "root:org:gone:" + exportName, wantErr: "reading apiexports"},
		"a successor of another identity": {successor: offering(otherCluster, "other", offer), flag: otherCluster + ":" + exportName, wantErr: "not identity"},
		"a successor that offers no key":  {successor: offering(otherCluster, hash, nil), flag: otherCluster + ":" + exportName, wantErr: "offers no master key"},
		"the holder itself":               {successor: offering(otherCluster, hash, offer), flag: exportName, wantErr: "its own successor"},
		"an invalid workspace path":       {successor: offering(otherCluster, hash, offer), flag: "Root:" + exportName, wantErr: "expected workspace-path:name"},
	}
	for title, cas := range refused {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			w := newWorld(t, []runtime.Object{exportIn(ownerCluster, hash), cas.successor})
			require.ErrorContains(t, run(w, cas.flag), cas.wantErr)
			assert.Nil(t, w.export(ownerCluster).Spec.Identity)
		})
	}
}

func TestShow(t *testing.T) {
	t.Parallel()

	master := newKey(t)
	run := func(w *world, platformKeysFile string) error {
		o := &ShowOptions{holderOptions: w.options(ownerCluster)}
		o.PlatformKeysFile = platformKeysFile
		if err := o.Complete([]string{"apiexport", exportName}); err != nil {
			return err
		}
		return o.Run(t.Context())
	}
	signed := func(t *testing.T) *apisv1alpha2.APIExport {
		t.Helper()
		w := newWorld(t, []runtime.Object{outsideExport(ownerCluster, master)})
		require.NoError(t, w.sign(func(o *SignOptions) {
			o.KeyFile = writeKey(t, master)
			o.Members = []string{otherCluster + "/" + exportName}
		}))
		return publish(t, w.export(ownerCluster))
	}

	t.Run("a valid native identity", func(t *testing.T) {
		t.Parallel()

		export := signed(t)
		export.Status.Conditions = conditionsv1alpha1.Conditions{{Type: identityv1alpha1.IdentityValid, Status: corev1.ConditionTrue}}
		w := newWorld(t, []runtime.Object{export})
		require.NoError(t, run(w, ""))

		out := w.out.String()
		for _, expected := range []string{
			"apiexports.apis.kcp.io/" + ownerCluster + "/" + exportName,
			export.Status.IdentityHash,
			"IdentityValid=True",
			"Verified:         yes",
			"the identity hash is its digest",
			"State:            valid",
			"Generation:       1",
			"apiexports.apis.kcp.io/" + otherCluster + "/" + exportName,
			"member, it proves that it has the master key",
		} {
			assert.Contains(t, out, expected)
		}
	})

	t.Run("a holder that publishes nothing", func(t *testing.T) {
		t.Parallel()

		w := newWorld(t, []runtime.Object{exportIn(ownerCluster, "")})
		require.NoError(t, run(w, ""))
		assert.Contains(t, w.out.String(), "Verified:         no, the holder publishes no state")
		assert.Contains(t, w.out.String(), "no IdentityValid condition")
	})

	t.Run("S16: a true condition over a status that does not verify", func(t *testing.T) {
		t.Parallel()

		export := signed(t)
		export.Status.Conditions = conditionsv1alpha1.Conditions{{Type: identityv1alpha1.IdentityValid, Status: corev1.ConditionTrue}}
		export.Status.Identity.Current.Members = nil
		w := newWorld(t, []runtime.Object{export})
		require.ErrorContains(t, run(w, ""), "does not verify")
		assert.Contains(t, w.out.String(), "IdentityValid=True")
		assert.Contains(t, w.out.String(), "Verified:         no")
	})

	t.Run("a recovered identity needs the platform keys", func(t *testing.T) {
		t.Parallel()

		platform, recovered := newKey(t), newKey(t)
		export := outsideExport(ownerCluster, master)
		recovery, err := identity.SignRecovery(platform, export.Status.IdentityHash, 4, identity.PublicKey(recovered), []identity.HolderReference{reference(ownerCluster)})
		require.NoError(t, err)
		export.Spec.Identity.Recovery = new(identity.RecoveryToAPI(recovery))
		export = publish(t, export)

		w := newWorld(t, []runtime.Object{export})
		require.ErrorContains(t, run(w, ""), "give --platform-keys-file")

		w = newWorld(t, []runtime.Object{export})
		require.NoError(t, run(w, writePublicKeys(t, platform)))
		assert.Contains(t, w.out.String(), "set by a platform recovery")
		assert.Contains(t, w.out.String(), "Recovery:         counter 4")
		assert.Contains(t, w.out.String(), "member, named by the statement in force")
	})
}

// legacyExport returns an APIExport with a legacy identity and its secret.
func legacyExport(t *testing.T, legacyKey string) (*apisv1alpha2.APIExport, *corev1.Secret) {
	t.Helper()

	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "kcp-system",
			Name:        exportName,
			Annotations: map[string]string{logicalcluster.AnnotationKey: ownerCluster},
		},
		Data: map[string][]byte{apisv1alpha1.SecretKeyAPIExportIdentity: []byte(legacyKey)},
	}
	hash, err := identity.IdentityHash(secret)
	require.NoError(t, err)
	legacyMaster, err := identity.LegacyMasterKey(secret)
	require.NoError(t, err)

	export := exportIn(ownerCluster, hash)
	export.Spec.Identity = &apisv1alpha2.Identity{SecretRef: &corev1.SecretReference{Namespace: secret.Namespace, Name: secret.Name}}
	export.Status.Identity = &identityv1alpha1.HolderStatus{Anchor: identity.PublicKey(legacyMaster)}
	return export, secret
}

// F15: the anchor is derived from the secret, not taken from status.
func TestCertify(t *testing.T) {
	t.Parallel()

	platform := newKey(t)
	run := func(w *world) error {
		o := &CertifyOptions{holderOptions: w.options(ownerCluster), PlatformKeyFile: writeKey(t, platform)}
		if err := o.Complete([]string{"apiexport", exportName}); err != nil {
			return err
		}
		if err := o.Validate(); err != nil {
			return err
		}
		return o.Run(t.Context())
	}

	t.Run("a key that is not in the platform key file signs nothing", func(t *testing.T) {
		t.Parallel()

		export, secret := legacyExport(t, "legacy-key")
		w := newWorld(t, []runtime.Object{export}, secret)
		o := &CertifyOptions{holderOptions: w.options(ownerCluster), PlatformKeyFile: writeKey(t, newKey(t))}
		o.PlatformKeysFile = writePublicKeys(t, platform)
		require.NoError(t, o.Complete([]string{"apiexport", exportName}))
		require.ErrorContains(t, o.Run(t.Context()), "is not in")
		assert.Nil(t, w.export(ownerCluster).Spec.Identity.Certification)
	})

	t.Run("a legacy identity is certified", func(t *testing.T) {
		t.Parallel()

		export, secret := legacyExport(t, "legacy-key")
		w := newWorld(t, []runtime.Object{export}, secret)
		require.NoError(t, run(w))

		certified := w.export(ownerCluster)
		require.NotNil(t, certified.Spec.Identity.Certification)
		state := requireVerifies(t, certified, identity.PublicKey(platform))
		assert.Equal(t, identity.AnchorCertified, state.AnchorStatus)
		assert.Equal(t, ed25519.PublicKey(export.Status.Identity.Anchor), state.Anchor)
	})

	refused := map[string]struct {
		mutate  func(export *apisv1alpha2.APIExport, secret *corev1.Secret)
		wantErr string
	}{
		"S15: the holder publishes another anchor than its secret gives": {
			mutate: func(export *apisv1alpha2.APIExport, _ *corev1.Secret) {
				export.Status.Identity.Anchor = identity.PublicKey(newKey(t))
			},
			wantErr: "not certified",
		},
		"the secret is the key of another identity": {
			mutate: func(_ *apisv1alpha2.APIExport, secret *corev1.Secret) {
				secret.Data[apisv1alpha1.SecretKeyAPIExportIdentity] = []byte("another-key")
			},
			wantErr: "is the key of identity",
		},
		"a native identity": {
			mutate: func(_ *apisv1alpha2.APIExport, secret *corev1.Secret) {
				delete(secret.Data, apisv1alpha1.SecretKeyAPIExportIdentity)
				identity.WriteKey(secret, identity.SecretKeyMaster, newKey(t))
			},
			wantErr: "holds no legacy key",
		},
		"a holder that joined by hash and has no secret": {
			mutate: func(export *apisv1alpha2.APIExport, _ *corev1.Secret) {
				export.Spec.Identity.SecretRef = nil
			},
			wantErr: "has no identity secret",
		},
		"a holder without an identity hash": {
			mutate: func(export *apisv1alpha2.APIExport, _ *corev1.Secret) {
				export.Status.IdentityHash = ""
			},
			wantErr: "has no identity hash yet",
		},
	}
	for title, cas := range refused {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			export, secret := legacyExport(t, "legacy-key")
			cas.mutate(export, secret)
			w := newWorld(t, []runtime.Object{export}, secret)
			require.ErrorContains(t, run(w), cas.wantErr)
			if identitySpec := w.export(ownerCluster).Spec.Identity; identitySpec != nil {
				assert.Nil(t, identitySpec.Certification)
			}
		})
	}
}

// F12: the recovery of the instance admin.
func TestRecover(t *testing.T) {
	t.Parallel()

	platform, master := newKey(t), newKey(t)
	run := func(w *world, configure func(*RecoverOptions)) error {
		o := &RecoverOptions{holderOptions: w.options(ownerCluster), PlatformKeyFile: writeKey(t, platform)}
		configure(o)
		if err := o.Complete([]string{"apiexport", exportName}); err != nil {
			return err
		}
		if err := o.Validate(); err != nil {
			return err
		}
		return o.Run(t.Context())
	}

	t.Run("to a key given as a file, with members", func(t *testing.T) {
		t.Parallel()

		fresh := newKey(t)
		w := newWorld(t, []runtime.Object{outsideExport(ownerCluster, master)})
		require.NoError(t, run(w, func(o *RecoverOptions) {
			o.MasterKeyFile = writePublicKeys(t, fresh)
			o.Members = []string{ownerCluster + "/" + exportName}
		}))

		state := requireVerifies(t, w.export(ownerCluster), identity.PublicKey(platform))
		assert.Equal(t, identity.AnchorRecovered, state.AnchorStatus)
		assert.Equal(t, identity.PublicKey(fresh), state.MasterKey)
		assert.Equal(t, int64(1), state.Recovery.Counter)
		assert.Equal(t, []identity.HolderReference{reference(ownerCluster)}, state.Members)
	})

	t.Run("to the offered key, after an earlier recovery", func(t *testing.T) {
		t.Parallel()

		offered := newKey(t)
		export := outsideExport(ownerCluster, master)
		export.Status.Identity.Recovery = &identityv1alpha1.Recovery{Counter: 6}
		export.Status.Identity.KeyOffer = &identityv1alpha1.KeyOffer{MasterKey: identity.PublicKey(offered), Generation: 1}
		w := newWorld(t, []runtime.Object{export})
		require.NoError(t, run(w, func(o *RecoverOptions) { o.OfferedKey = true }))

		recovery := w.export(ownerCluster).Spec.Identity.Recovery
		require.NotNil(t, recovery)
		assert.Equal(t, int64(7), recovery.Counter)
		assert.Equal(t, []byte(identity.PublicKey(offered)), recovery.MasterKey)
	})

	refused := map[string]struct {
		mutate    func(*apisv1alpha2.APIExport)
		configure func(*RecoverOptions)
		wantErr   string
	}{
		"a key that is not in the platform key file": {
			configure: func(o *RecoverOptions) {
				o.MasterKey = encodeKey(identity.PublicKey(newKey(t)))
				o.PlatformKeysFile = writePublicKeys(t, newKey(t))
			},
			wantErr: "is not in",
		},
		"no key to recover to": {
			configure: func(*RecoverOptions) {},
			wantErr:   "exactly one of",
		},
		"two keys to recover to": {
			configure: func(o *RecoverOptions) {
				o.MasterKey = encodeKey(identity.PublicKey(newKey(t)))
				o.OfferedKey = true
			},
			wantErr: "exactly one of",
		},
		"a key that was the master key before": {
			configure: func(o *RecoverOptions) { o.MasterKey = encodeKey(identity.PublicKey(master)) },
			wantErr:   "was a master key of identity",
		},
		"no key offered": {
			configure: func(o *RecoverOptions) { o.OfferedKey = true },
			wantErr:   "offers no master key",
		},
		"a recovery with the highest counter": {
			mutate: func(export *apisv1alpha2.APIExport) {
				export.Status.Identity.Recovery = &identityv1alpha1.Recovery{Counter: identity.MaxGeneration}
			},
			configure: func(o *RecoverOptions) { o.MasterKey = encodeKey(identity.PublicKey(newKey(t))) },
			wantErr:   "cannot be recovered again",
		},
		"a key that is none": {
			configure: func(o *RecoverOptions) { o.MasterKey = "c2hvcnQ=" },
			wantErr:   "expected 32",
		},
	}
	for title, cas := range refused {
		t.Run(title, func(t *testing.T) {
			t.Parallel()

			export := outsideExport(ownerCluster, master)
			if cas.mutate != nil {
				cas.mutate(export)
			}
			w := newWorld(t, []runtime.Object{export})
			require.ErrorContains(t, run(w, cas.configure), cas.wantErr)
			assert.Nil(t, w.export(ownerCluster).Spec.Identity.Recovery)
		})
	}
}
