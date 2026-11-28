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

// HolderReference names an object that holds an identity.
type HolderReference struct {
	// group is the API group of the holder.
	//
	// +optional
	// +kubebuilder:validation:MaxLength=253
	Group string `json:"group,omitempty"`

	// resource is the resource of the holder, e.g. apiexports.
	//
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	Resource string `json:"resource"`

	// cluster is the name of the logical cluster the holder lives in.
	// It is not a workspace path.
	//
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	Cluster string `json:"cluster"`

	// name is the name of the holder.
	//
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
}

// SealType tells what a seal in the platform log authorises.
//
// +kubebuilder:validation:Enum=recovery;certification
type SealType string

const (
	// SealRecovery authorises a recovery event of an identity.
	SealRecovery SealType = "recovery"
	// SealCertification binds the hash of a legacy identity to its inception event.
	SealCertification SealType = "certification"
)

// Seal anchors the digest of an event of another log.
type Seal struct {
	// type tells what the seal authorises.
	//
	// +required
	Type SealType `json:"type"`

	// identityHash is the identity the sealed event belongs to.
	//
	// +required
	// +kubebuilder:validation:Pattern=`^[a-f0-9]{64}$`
	IdentityHash string `json:"identityHash"`

	// sequence is the position of the sealed recovery event.
	// It is zero for a certification.
	//
	// +optional
	// +kubebuilder:validation:Minimum=0
	Sequence int64 `json:"sequence,omitempty"`

	// digest is the digest of the sealed event.
	//
	// +required
	// +kubebuilder:validation:Pattern=`^[a-f0-9]{64}$`
	Digest string `json:"digest"`
}

// Event is one entry of the log of an identity. Exactly one of inception,
// rotate and recovery is set.
//
// +kubebuilder:validation:XValidation:rule="(has(self.inception) ? 1 : 0) + (has(self.rotate) ? 1 : 0) + (has(self.recovery) ? 1 : 0) == 1",message="exactly one of inception, rotate, recovery must be set"
type Event struct {
	// inception starts the log.
	//
	// +optional
	Inception *InceptionEvent `json:"inception,omitempty"`

	// rotate replaces the key that has authority over the identity.
	//
	// +optional
	Rotate *RotateEvent `json:"rotate,omitempty"`

	// recovery replaces the event at its position and everything after it.
	// It is authorised by a seal in the platform log.
	//
	// +optional
	Recovery *RecoveryEvent `json:"recovery,omitempty"`

	// signature is the signature of the key the event reveals over the event.
	// A recovery event has none.
	//
	// +optional
	// +kubebuilder:validation:MaxLength=128
	Signature []byte `json:"signature,omitempty"`
}

// InceptionEvent starts a log. It is signed by publicKey.
type InceptionEvent struct {
	// version is the format version of the event.
	//
	// +required
	Version int32 `json:"version"`

	// algorithm names the signature and digest algorithm of the event.
	//
	// +required
	// +kubebuilder:validation:MaxLength=63
	Algorithm string `json:"algorithm"`

	// publicKey is the key that signs the event.
	//
	// +required
	// +kubebuilder:validation:MaxLength=128
	PublicKey []byte `json:"publicKey"`

	// nextKeyDigests are the digests of the keys that may sign the next event.
	//
	// +required
	// +listType=atomic
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=4
	// +kubebuilder:validation:items:Pattern=`^[a-f0-9]{64}$`
	NextKeyDigests []string `json:"nextKeyDigests"`

	// members are the holders that serve the identity.
	//
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=16
	Members []HolderReference `json:"members,omitempty"`

	// sharedMemberKey is the public key a holder proves membership with
	// when it is not named in members.
	//
	// +optional
	// +kubebuilder:validation:MaxLength=128
	SharedMemberKey []byte `json:"sharedMemberKey,omitempty"`
}

// RotateEvent reveals publicKey, whose digest the previous event committed to,
// and is signed by it.
type RotateEvent struct {
	// version is the format version of the event.
	//
	// +required
	Version int32 `json:"version"`

	// algorithm names the signature and digest algorithm of the event.
	//
	// +required
	// +kubebuilder:validation:MaxLength=63
	Algorithm string `json:"algorithm"`

	// sequence is the position of the event in the log.
	//
	// +required
	// +kubebuilder:validation:Minimum=1
	Sequence int64 `json:"sequence"`

	// previous is the digest of the event before this one.
	//
	// +required
	// +kubebuilder:validation:Pattern=`^[a-f0-9]{64}$`
	Previous string `json:"previous"`

	// publicKey is the revealed key that signs the event.
	//
	// +required
	// +kubebuilder:validation:MaxLength=128
	PublicKey []byte `json:"publicKey"`

	// nextKeyDigests are the digests of the keys that may sign the next event.
	//
	// +required
	// +listType=atomic
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=4
	// +kubebuilder:validation:items:Pattern=`^[a-f0-9]{64}$`
	NextKeyDigests []string `json:"nextKeyDigests"`

	// members are the holders that serve the identity.
	//
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=16
	Members []HolderReference `json:"members,omitempty"`

	// sharedMemberKey is the public key a holder proves membership with
	// when it is not named in members. An event without it revokes the key.
	//
	// +optional
	// +kubebuilder:validation:MaxLength=128
	SharedMemberKey []byte `json:"sharedMemberKey,omitempty"`

	// seals anchor events of other logs. Only the platform log carries seals.
	//
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=1024
	Seals []Seal `json:"seals,omitempty"`
}

// RecoveryEvent replaces the event at sequence and everything after it.
// It carries no signature, a seal in the platform log authorises it.
type RecoveryEvent struct {
	// version is the format version of the event.
	//
	// +required
	Version int32 `json:"version"`

	// algorithm names the signature and digest algorithm of the event.
	//
	// +required
	// +kubebuilder:validation:MaxLength=63
	Algorithm string `json:"algorithm"`

	// sequence is the position of the event in the log.
	//
	// +required
	// +kubebuilder:validation:Minimum=1
	Sequence int64 `json:"sequence"`

	// previous is the digest of the event before this one.
	//
	// +required
	// +kubebuilder:validation:Pattern=`^[a-f0-9]{64}$`
	Previous string `json:"previous"`

	// nextKeyDigests are the digests of the keys that may sign the next event.
	//
	// +required
	// +listType=atomic
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=4
	// +kubebuilder:validation:items:Pattern=`^[a-f0-9]{64}$`
	NextKeyDigests []string `json:"nextKeyDigests"`

	// members are the holders that serve the identity.
	//
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=16
	Members []HolderReference `json:"members,omitempty"`
}

// SharedMemberProof shows that a holder has the shared member key of an identity.
type SharedMemberProof struct {
	// signature is the signature of the shared member key
	// over the identity hash and the reference of the holder.
	//
	// +required
	// +kubebuilder:validation:MaxLength=128
	Signature []byte `json:"signature"`
}

// Pin is the last state of an identity a consumer accepted.
// A consumer only accepts a log that extends its pin.
type Pin struct {
	// sequence is the position of the last event accepted.
	//
	// +optional
	// +kubebuilder:validation:Minimum=0
	Sequence int64 `json:"sequence"`

	// digest is the digest of the last event accepted.
	//
	// +required
	// +kubebuilder:validation:Pattern=`^[a-f0-9]{64}$`
	Digest string `json:"digest"`

	// platformSequence is the position in the platform log of the seal
	// of the last recovery accepted. It is zero without one.
	//
	// +optional
	// +kubebuilder:validation:Minimum=0
	PlatformSequence int64 `json:"platformSequence,omitempty"`
}
