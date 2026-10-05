// SPDX-License-Identifier: Apache-2.0

package cpkit

import (
	"crypto/ed25519"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/client/helpers"
)

// SignFleetConfig signs a fleet-config bundle with the given CP key
// (guide §17.1). It sets signed_by = keyID, clears any existing signature,
// computes the canonical JSON (object keys sorted lexicographically at
// every level, no insignificant whitespace, UTF-8, arrays in their given
// order, the signature field removed) and stores the Ed25519 signature
// base64url (no padding). The canonicalizer is the one shared with the
// agent's verifier (task 37). The caller chooses generation (must be > 0).
// The returned SignedBundle carries the signature and raw bytes so it can
// be marshaled and verified.
func SignFleetConfig(b apitypes.FleetConfig, keyID string, priv ed25519.PrivateKey) (apitypes.SignedBundle, error) {
	return helpers.SignFleetConfig(b, keyID, priv)
}
