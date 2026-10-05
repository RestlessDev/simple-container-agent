// SPDX-License-Identifier: Apache-2.0

// Package fleet implements the signed, generation-numbered fleet-config
// bundle of API guide §17 (task 37): canonical JSON, signature
// verification, the local safety rails, atomic apply (push and pull),
// the resolved firewall group source, and the host resolver for
// direct-mode {host} entries.
package fleet

import (
	"encoding/json"
	"errors"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Canonical returns the canonical JSON of a signed bundle: object keys
// sorted lexicographically at every level, no insignificant whitespace,
// UTF-8 not escaped, arrays in their given order (the order of cp_keys
// and group entries is significant), with the signature field removed
// (signed_by stays and is signed). The bytes are exactly what the CP
// signs and agents verify (guide §17.1).
//
// A bundle parsed with apitypes.ParseSignedBundle re-canonicalizes from
// its raw bytes, so unknown/future fields survive verification; a
// bundle built in memory marshals from its fields.
func Canonical(b apitypes.SignedBundle) ([]byte, error) {
	if len(b.Raw) > 0 {
		return apitypes.CanonicalJSON(b.Raw, "signature")
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	return apitypes.CanonicalJSON(raw, "signature")
}

// ErrNoSignature is returned when a bundle has no signature field.
var ErrNoSignature = errors.New("fleet: bundle has no signature")
