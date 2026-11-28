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

// LogFromStatus returns the log a holder stores in its status.
func LogFromStatus(status *identityv1alpha1.HolderStatus) Log {
	if status == nil {
		return Log{}
	}
	return Log{
		Events: EventsFromAPI(status.Log),
		Fork:   EventsFromAPI(status.Fork),
	}
}

// EventsFromAPI converts events of the API to events that can be verified.
func EventsFromAPI(in []identityv1alpha1.Event) []Event {
	if in == nil {
		return nil
	}
	out := make([]Event, 0, len(in))
	for _, event := range in {
		out = append(out, eventFromAPI(event))
	}
	return out
}

// EventsToAPI converts events to their API form.
func EventsToAPI(in []Event) []identityv1alpha1.Event {
	if in == nil {
		return nil
	}
	out := make([]identityv1alpha1.Event, 0, len(in))
	for _, event := range in {
		out = append(out, eventToAPI(event))
	}
	return out
}

// ReferenceFromAPI converts a holder reference of the API.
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

// PinFromAPI converts a pin of the API.
func PinFromAPI(in identityv1alpha1.Pin) Pin {
	return Pin{
		Sequence:         in.Sequence,
		Digest:           in.Digest,
		PlatformSequence: in.PlatformSequence,
	}
}

// PinToAPI converts a pin to its API form.
func PinToAPI(in Pin) identityv1alpha1.Pin {
	return identityv1alpha1.Pin{
		Sequence:         in.Sequence,
		Digest:           in.Digest,
		PlatformSequence: in.PlatformSequence,
	}
}

func eventFromAPI(in identityv1alpha1.Event) Event {
	out := Event{Signature: in.Signature}
	if body := in.Inception; body != nil {
		out.Inception = &Inception{
			Version:         int(body.Version),
			Algorithm:       body.Algorithm,
			PublicKey:       body.PublicKey,
			NextKeyDigests:  body.NextKeyDigests,
			Members:         referencesFromAPI(body.Members),
			SharedMemberKey: body.SharedMemberKey,
		}
	}
	if body := in.Rotate; body != nil {
		out.Rotate = &Rotate{
			Version:         int(body.Version),
			Algorithm:       body.Algorithm,
			Sequence:        body.Sequence,
			Previous:        body.Previous,
			PublicKey:       body.PublicKey,
			NextKeyDigests:  body.NextKeyDigests,
			Members:         referencesFromAPI(body.Members),
			SharedMemberKey: body.SharedMemberKey,
			Seals:           sealsFromAPI(body.Seals),
		}
	}
	if body := in.Recovery; body != nil {
		out.Recovery = &Recovery{
			Version:        int(body.Version),
			Algorithm:      body.Algorithm,
			Sequence:       body.Sequence,
			Previous:       body.Previous,
			NextKeyDigests: body.NextKeyDigests,
			Members:        referencesFromAPI(body.Members),
		}
	}
	return out
}

func eventToAPI(in Event) identityv1alpha1.Event {
	out := identityv1alpha1.Event{Signature: in.Signature}
	if body := in.Inception; body != nil {
		out.Inception = &identityv1alpha1.InceptionEvent{
			Version:         int32(body.Version), //nolint:gosec // G115: a verified event has version FormatVersion.
			Algorithm:       body.Algorithm,
			PublicKey:       body.PublicKey,
			NextKeyDigests:  body.NextKeyDigests,
			Members:         referencesToAPI(body.Members),
			SharedMemberKey: body.SharedMemberKey,
		}
	}
	if body := in.Rotate; body != nil {
		out.Rotate = &identityv1alpha1.RotateEvent{
			Version:         int32(body.Version), //nolint:gosec // G115: a verified event has version FormatVersion.
			Algorithm:       body.Algorithm,
			Sequence:        body.Sequence,
			Previous:        body.Previous,
			PublicKey:       body.PublicKey,
			NextKeyDigests:  body.NextKeyDigests,
			Members:         referencesToAPI(body.Members),
			SharedMemberKey: body.SharedMemberKey,
			Seals:           sealsToAPI(body.Seals),
		}
	}
	if body := in.Recovery; body != nil {
		out.Recovery = &identityv1alpha1.RecoveryEvent{
			Version:        int32(body.Version), //nolint:gosec // G115: a verified event has version FormatVersion.
			Algorithm:      body.Algorithm,
			Sequence:       body.Sequence,
			Previous:       body.Previous,
			NextKeyDigests: body.NextKeyDigests,
			Members:        referencesToAPI(body.Members),
		}
	}
	return out
}

func referencesFromAPI(in []identityv1alpha1.HolderReference) []HolderReference {
	if in == nil {
		return nil
	}
	out := make([]HolderReference, 0, len(in))
	for _, reference := range in {
		out = append(out, ReferenceFromAPI(reference))
	}
	return out
}

func referencesToAPI(in []HolderReference) []identityv1alpha1.HolderReference {
	if in == nil {
		return nil
	}
	out := make([]identityv1alpha1.HolderReference, 0, len(in))
	for _, reference := range in {
		out = append(out, ReferenceToAPI(reference))
	}
	return out
}

func sealsFromAPI(in []identityv1alpha1.Seal) []Seal {
	if in == nil {
		return nil
	}
	out := make([]Seal, 0, len(in))
	for _, seal := range in {
		out = append(out, Seal{
			Type:         SealType(seal.Type),
			IdentityHash: seal.IdentityHash,
			Sequence:     seal.Sequence,
			Digest:       seal.Digest,
		})
	}
	return out
}

func sealsToAPI(in []Seal) []identityv1alpha1.Seal {
	if in == nil {
		return nil
	}
	out := make([]identityv1alpha1.Seal, 0, len(in))
	for _, seal := range in {
		out = append(out, identityv1alpha1.Seal{
			Type:         identityv1alpha1.SealType(seal.Type),
			IdentityHash: seal.IdentityHash,
			Sequence:     seal.Sequence,
			Digest:       seal.Digest,
		})
	}
	return out
}
