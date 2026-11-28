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
	identityv1alpha1 "github.com/kcp-dev/sdk/apis/identity/v1alpha1"
)

// ReferenceFromAPI converts a holder reference from its API form.
func ReferenceFromAPI(in identityv1alpha1.HolderReference) HolderReference {
	return HolderReference{
		Group:    in.Group,
		Resource: in.Resource,
		Cluster:  in.Cluster,
		Name:     in.Name,
	}
}

// ReferenceToAPI converts a holder reference to its API form.
func ReferenceToAPI(in HolderReference) identityv1alpha1.HolderReference {
	return identityv1alpha1.HolderReference{
		Group:    in.Group,
		Resource: in.Resource,
		Cluster:  in.Cluster,
		Name:     in.Name,
	}
}

// ReferencesFromAPI converts a list of holder references from its API form.
func ReferencesFromAPI(in []identityv1alpha1.HolderReference) []HolderReference {
	if len(in) == 0 {
		return nil
	}
	out := make([]HolderReference, 0, len(in))
	for _, reference := range in {
		out = append(out, ReferenceFromAPI(reference))
	}
	return out
}

// ReferencesToAPI converts a list of holder references to its API form.
func ReferencesToAPI(in []HolderReference) []identityv1alpha1.HolderReference {
	if len(in) == 0 {
		return nil
	}
	out := make([]identityv1alpha1.HolderReference, 0, len(in))
	for _, reference := range in {
		out = append(out, ReferenceToAPI(reference))
	}
	return out
}

// StatementFromAPI converts a signed statement from its API form.
func StatementFromAPI(in identityv1alpha1.Statement) SignedStatement {
	return SignedStatement{
		Statement: Statement{
			Version:         in.Version,
			Algorithm:       in.Algorithm,
			IdentityHash:    in.IdentityHash,
			Generation:      in.Generation,
			MasterKey:       in.MasterKey,
			Members:         ReferencesFromAPI(in.Members),
			NextMasterKey:   in.NextMasterKey,
			NextMasterProof: in.NextMasterProof,
		},
		Signature: in.Signature,
	}
}

// StatementToAPI converts a signed statement to its API form.
func StatementToAPI(in SignedStatement) identityv1alpha1.Statement {
	return identityv1alpha1.Statement{
		Version:         in.Version,
		Algorithm:       in.Algorithm,
		IdentityHash:    in.IdentityHash,
		Generation:      in.Generation,
		MasterKey:       in.MasterKey,
		Members:         ReferencesToAPI(in.Members),
		NextMasterKey:   in.NextMasterKey,
		NextMasterProof: in.NextMasterProof,
		Signature:       in.Signature,
	}
}

// PossessionProofFromAPI converts a possession proof from its API form.
func PossessionProofFromAPI(in identityv1alpha1.PossessionProof) PossessionProof {
	return PossessionProof{Signature: in.Signature}
}

// PossessionProofToAPI converts a possession proof to its API form.
func PossessionProofToAPI(in PossessionProof) identityv1alpha1.PossessionProof {
	return identityv1alpha1.PossessionProof{Signature: in.Signature}
}

// CertificationFromAPI converts a certification from its API form.
func CertificationFromAPI(in identityv1alpha1.Certification) Certification {
	return Certification{
		Version:      in.Version,
		Algorithm:    in.Algorithm,
		IdentityHash: in.IdentityHash,
		Anchor:       in.Anchor,
		Signature:    in.Signature,
	}
}

// CertificationToAPI converts a certification to its API form.
func CertificationToAPI(in Certification) identityv1alpha1.Certification {
	return identityv1alpha1.Certification{
		Version:      in.Version,
		Algorithm:    in.Algorithm,
		IdentityHash: in.IdentityHash,
		Anchor:       in.Anchor,
		Signature:    in.Signature,
	}
}

// RecoveryFromAPI converts a recovery from its API form.
func RecoveryFromAPI(in identityv1alpha1.Recovery) Recovery {
	return Recovery{
		Version:      in.Version,
		Algorithm:    in.Algorithm,
		IdentityHash: in.IdentityHash,
		Counter:      in.Counter,
		MasterKey:    in.MasterKey,
		Members:      ReferencesFromAPI(in.Members),
		Signature:    in.Signature,
	}
}

// RecoveryToAPI converts a recovery to its API form.
func RecoveryToAPI(in Recovery) identityv1alpha1.Recovery {
	return identityv1alpha1.Recovery{
		Version:      in.Version,
		Algorithm:    in.Algorithm,
		IdentityHash: in.IdentityHash,
		Counter:      in.Counter,
		MasterKey:    in.MasterKey,
		Members:      ReferencesToAPI(in.Members),
		Signature:    in.Signature,
	}
}

// PinFromAPI converts a pin from its API form.
func PinFromAPI(in identityv1alpha1.Pin) Pin {
	return Pin{
		Anchor:          in.Anchor,
		ChainLength:     int(in.ChainLength),
		LastTransition:  in.LastTransition,
		Generation:      in.Generation,
		Statement:       in.Statement,
		RecoveryCounter: in.RecoveryCounter,
	}
}

// PinToAPI converts a pin to its API form.
func PinToAPI(in Pin) identityv1alpha1.Pin {
	return identityv1alpha1.Pin{
		Anchor:          in.Anchor,
		ChainLength:     int32(in.ChainLength), //nolint:gosec // a pin is made from a chain of at most MaxChainLength
		LastTransition:  in.LastTransition,
		Generation:      in.Generation,
		Statement:       in.Statement,
		RecoveryCounter: in.RecoveryCounter,
	}
}

// RecordFromAPI returns the record in the status of a holder.
// Nothing in it is verified.
func RecordFromAPI(status *identityv1alpha1.HolderStatus) Record {
	if status == nil {
		return Record{}
	}

	record := Record{Anchor: status.Anchor}
	if status.Certification != nil {
		record.Certification = new(CertificationFromAPI(*status.Certification))
	}
	if status.Recovery != nil {
		record.Recovery = new(RecoveryFromAPI(*status.Recovery))
	}
	if status.Current != nil {
		record.Current = new(StatementFromAPI(*status.Current))
	}
	record.Chain = statementsFromAPI(status.Chain)
	record.Evidence = statementsFromAPI(status.Evidence)
	return record
}

// StoreRecord writes the record into the status of a holder.
// Fields of the status that are not part of a record are kept.
func StoreRecord(status *identityv1alpha1.HolderStatus, record Record) {
	status.Anchor = record.Anchor
	status.Certification = nil
	if record.Certification != nil {
		status.Certification = new(CertificationToAPI(*record.Certification))
	}
	status.Recovery = nil
	if record.Recovery != nil {
		status.Recovery = new(RecoveryToAPI(*record.Recovery))
	}
	status.Current = nil
	if record.Current != nil {
		status.Current = new(StatementToAPI(*record.Current))
	}
	status.Chain = statementsToAPI(record.Chain)
	status.Evidence = statementsToAPI(record.Evidence)
}

func statementsFromAPI(in []identityv1alpha1.Statement) []SignedStatement {
	if len(in) == 0 {
		return nil
	}
	out := make([]SignedStatement, 0, len(in))
	for _, statement := range in {
		out = append(out, StatementFromAPI(statement))
	}
	return out
}

func statementsToAPI(in []SignedStatement) []identityv1alpha1.Statement {
	if len(in) == 0 {
		return nil
	}
	out := make([]identityv1alpha1.Statement, 0, len(in))
	for _, statement := range in {
		out = append(out, StatementToAPI(statement))
	}
	return out
}
