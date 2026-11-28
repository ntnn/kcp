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

// Pin is the last state of an identity a consumer accepted.
type Pin struct {
	// Sequence is the position of the last event accepted.
	Sequence int64 `json:"sequence"`
	// Digest is the digest of the last event accepted.
	Digest string `json:"digest"`
	// PlatformSequence is the position in the platform log of the seal
	// of the last recovery accepted, zero without one.
	PlatformSequence int64 `json:"platformSequence"`
}

// PinOf returns the pin of the last event of a verified log.
func PinOf(state State) Pin {
	return Pin{
		Sequence:         state.Sequence,
		Digest:           state.Head,
		PlatformSequence: state.RecoverySeal,
	}
}

// Extends tells whether a consumer that accepted pin may accept the verified log:
// the pinned event is on its chain, or a recovery sealed after the pin superseded it.
// A forked log extends nothing.
func Extends(pin Pin, state State) bool {
	if !state.Valid() {
		return false
	}

	onChain := pin.Sequence >= 0 &&
		pin.Sequence < int64(len(state.digests)) &&
		state.digests[pin.Sequence] == pin.Digest
	if onChain {
		return true
	}

	return state.RecoverySeal > pin.PlatformSequence
}
