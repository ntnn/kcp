/*
Copyright 2025 The kcp Authors.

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

package v1alpha1

// HolderReference names an object that holds an identity by its location.
type HolderReference struct {
	// group is the API group of the holder.
	//
	// +optional
	// +kubebuilder:validation:MaxLength=253
	Group string `json:"group,omitempty"`

	// resource is the resource of the holder, for example apiexports.
	//
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Resource string `json:"resource"`

	// cluster is the name of the logical cluster the holder lives in.
	// It is the name, not a workspace path.
	//
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Cluster string `json:"cluster"`

	// name is the name of the holder.
	//
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
}

// Statement is signed by the master key of an identity.
// It names every holder that may serve the identity
// and, on a transition, the next master key.
type Statement struct {
	// version is the format version of the signed content.
	//
	// +required
	Version int32 `json:"version"`

	// algorithm names the signature and digest algorithms.
	//
	// +required
	// +kubebuilder:validation:MaxLength=64
	Algorithm string `json:"algorithm"`

	// identityHash is the identity the statement is about.
	//
	// +required
	// +kubebuilder:validation:MaxLength=64
	IdentityHash string `json:"identityHash"`

	// generation orders the statements of an identity.
	// A statement with a higher generation replaces one with a lower.
	//
	// +required
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=9007199254740991
	Generation int64 `json:"generation"`

	// masterKey is the public key that signed the statement.
	//
	// +required
	// +kubebuilder:validation:MaxLength=44
	MasterKey []byte `json:"masterKey"`

	// members lists every holder that may serve the identity without having the master key.
	//
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=32
	Members []HolderReference `json:"members,omitempty"`

	// nextMasterKey is set on a transition: the public key that is master key from here on.
	//
	// +optional
	// +kubebuilder:validation:MaxLength=44
	NextMasterKey []byte `json:"nextMasterKey,omitempty"`

	// nextMasterProof is the signature of the next master key over identity hash and generation.
	//
	// +optional
	// +kubebuilder:validation:MaxLength=88
	NextMasterProof []byte `json:"nextMasterProof,omitempty"`

	// signature is the signature of masterKey over the fields above.
	//
	// +required
	// +kubebuilder:validation:MaxLength=88
	Signature []byte `json:"signature"`
}

// PossessionProof shows that a holder has the master key of an identity.
type PossessionProof struct {
	// signature is the signature of the current master key
	// over the identity hash and the location of the holder.
	//
	// +required
	// +kubebuilder:validation:MaxLength=88
	Signature []byte `json:"signature"`
}

// Certification binds the hash of an identity that predates signed identities to its anchor.
// It is signed by a platform key.
type Certification struct {
	// version is the format version of the signed content.
	//
	// +required
	Version int32 `json:"version"`

	// algorithm names the signature and digest algorithms.
	//
	// +required
	// +kubebuilder:validation:MaxLength=64
	Algorithm string `json:"algorithm"`

	// identityHash is the identity the certification is about.
	//
	// +required
	// +kubebuilder:validation:MaxLength=64
	IdentityHash string `json:"identityHash"`

	// anchor is the first master public key of the identity.
	//
	// +required
	// +kubebuilder:validation:MaxLength=44
	Anchor []byte `json:"anchor"`

	// signature is the signature of a platform key over the fields above.
	//
	// +required
	// +kubebuilder:validation:MaxLength=88
	Signature []byte `json:"signature"`
}

// Recovery replaces the anchor of an identity.
// Chain and statements start again below the master key it names.
// It is signed by a platform key.
type Recovery struct {
	// version is the format version of the signed content.
	//
	// +required
	Version int32 `json:"version"`

	// algorithm names the signature and digest algorithms.
	//
	// +required
	// +kubebuilder:validation:MaxLength=64
	Algorithm string `json:"algorithm"`

	// identityHash is the identity the recovery is about.
	//
	// +required
	// +kubebuilder:validation:MaxLength=64
	IdentityHash string `json:"identityHash"`

	// counter orders the recoveries of an identity. The highest counter wins.
	//
	// +required
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=9007199254740991
	Counter int64 `json:"counter"`

	// masterKey is the public key that is master key from here on.
	// It must never have been a master key of the identity before.
	//
	// +required
	// +kubebuilder:validation:MaxLength=44
	MasterKey []byte `json:"masterKey"`

	// members lists every holder that may serve the identity without having the master key.
	//
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=32
	Members []HolderReference `json:"members,omitempty"`

	// signature is the signature of a platform key over the fields above.
	//
	// +required
	// +kubebuilder:validation:MaxLength=88
	Signature []byte `json:"signature"`
}

// KeyOffer is a master key that is ready to take over an identity.
type KeyOffer struct {
	// masterKey is the public key that is offered as the next master key.
	//
	// +required
	// +kubebuilder:validation:MaxLength=44
	MasterKey []byte `json:"masterKey"`

	// generation is the generation of the transition the proof was made for.
	//
	// +required
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=9007199254740991
	Generation int64 `json:"generation"`

	// proof is the signature of masterKey over identity hash and generation.
	//
	// +required
	// +kubebuilder:validation:MaxLength=88
	Proof []byte `json:"proof"`
}

// Successor names the holder an identity is handed to, and the key it offered.
type Successor struct {
	// reference is the location of the successor.
	//
	// +required
	Reference HolderReference `json:"reference"`

	// The offer must be read from the successor's own workspace.
	KeyOffer `json:",inline"`
}

// Pin is what a consumer remembers of an identity it accepted.
// A later state of the identity is accepted only when it extends the pin.
type Pin struct {
	// anchor is the key the chain of the identity starts from.
	//
	// +required
	// +kubebuilder:validation:MaxLength=44
	Anchor []byte `json:"anchor"`

	// chainLength is the number of master key transitions that were accepted.
	//
	// +optional
	ChainLength int32 `json:"chainLength,omitempty"`

	// lastTransition is the digest of the last accepted transition.
	//
	// +optional
	// +kubebuilder:validation:MaxLength=64
	LastTransition string `json:"lastTransition,omitempty"`

	// generation is the generation of the statement that was in force.
	//
	// +optional
	Generation int64 `json:"generation,omitempty"`

	// statement is the digest of the statement that was in force.
	//
	// +optional
	// +kubebuilder:validation:MaxLength=64
	Statement string `json:"statement,omitempty"`

	// recoveryCounter is the counter of the recovery the anchor comes from.
	//
	// +optional
	RecoveryCounter int64 `json:"recoveryCounter,omitempty"`
}

// HolderSpec is what the owner of a holder wants for its identity.
// Everything signed in here is verified before it is used.
type HolderSpec struct {
	// hash joins an existing identity instead of creating one.
	// The holder serves the identity once a statement of the identity names it.
	// It cannot be changed.
	//
	// +optional
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	Hash string `json:"hash,omitempty"`

	// masterKey creates an identity whose master private key is kept outside of kcp.
	// No secret is created; statements and proofs are signed outside
	// and handed in through statement and possessionProof.
	// The identity hash is its digest and never changes:
	// a holder whose masterKey is changed afterwards reports an invalid identity.
	//
	// +optional
	// +kubebuilder:validation:MaxLength=44
	MasterKey []byte `json:"masterKey,omitempty"`

	// members lists every holder that may serve the identity without having the master key.
	// A holder that has the master key signs a statement when this list changes.
	//
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=32
	Members []HolderReference `json:"members,omitempty"`

	// successor hands the identity to the master key of another holder.
	//
	// +optional
	Successor *Successor `json:"successor,omitempty"`

	// statement is a statement that was signed outside of kcp.
	//
	// +optional
	Statement *Statement `json:"statement,omitempty"`

	// possessionProof is a possession proof for this holder that was signed outside of kcp.
	//
	// +optional
	PossessionProof *PossessionProof `json:"possessionProof,omitempty"`

	// certification is a certification of the identity signed by a platform key.
	//
	// +optional
	Certification *Certification `json:"certification,omitempty"`

	// recovery is a recovery of the identity signed by a platform key.
	//
	// +optional
	Recovery *Recovery `json:"recovery,omitempty"`
}

// HolderStatus is what a holder publishes about its identity.
// Nothing in here is trusted because it is written here:
// every part is verified by signature where it is used.
type HolderStatus struct {
	// anchor is the key the chain of the identity starts from:
	// its first master public key, or the master key of the recovery.
	//
	// +optional
	// +kubebuilder:validation:MaxLength=44
	Anchor []byte `json:"anchor,omitempty"`

	// certification binds the hash of an identity that predates signed identities to the anchor.
	//
	// +optional
	Certification *Certification `json:"certification,omitempty"`

	// recovery is the platform recovery the anchor comes from.
	//
	// +optional
	Recovery *Recovery `json:"recovery,omitempty"`

	// chain holds the master key transitions in order.
	//
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=16
	Chain []Statement `json:"chain,omitempty"`

	// current is the statement in force, unless that is the last transition.
	//
	// +optional
	Current *Statement `json:"current,omitempty"`

	// evidence holds the statements that prove a fork or a conflict.
	//
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=2
	Evidence []Statement `json:"evidence,omitempty"`

	// possessionProof shows that this holder has the current master key.
	//
	// +optional
	PossessionProof *PossessionProof `json:"possessionProof,omitempty"`

	// keyOffer is a master key in the secret of this holder that is ready to take over the identity.
	// A successor is named with the offer read in the workspace of this holder.
	//
	// +optional
	KeyOffer *KeyOffer `json:"keyOffer,omitempty"`

	// membersDigest is the digest of the spec.identity.members this holder acted on last.
	//
	// +optional
	// +kubebuilder:validation:MaxLength=64
	MembersDigest string `json:"membersDigest,omitempty"`
}
