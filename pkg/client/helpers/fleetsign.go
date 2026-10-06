// SPDX-License-Identifier: Apache-2.0

package helpers

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// SignFleetConfig signs a fleet-config bundle (guide §17.1). It sets
// signed_by to keyID and computes the signature over the canonical JSON
// of the bundle with the signature field removed (signed_by stays and is
// signed). The returned SignedBundle has no Raw: MarshalJSON emits the
// full bundle from its fields, so signed_by and signature round-trip
// through the wire.
func SignFleetConfig(b apitypes.FleetConfig, keyID string, key ed25519.PrivateKey) (apitypes.SignedBundle, error) {
	sb := apitypes.SignedBundle{
		FleetConfig: b,
		SignedBy:    keyID,
	}
	canon, err := sb.SigningBytes()
	if err != nil {
		return apitypes.SignedBundle{}, err
	}
	sig := ed25519.Sign(key, canon)
	sb.Signature = base64.RawURLEncoding.EncodeToString(sig)
	return sb, nil
}

// VerifyFleetConfig verifies a signed bundle against the given public
// key (the CP key whose id matches signed_by). It returns the canonical
// bytes that were verified.
func VerifyFleetConfig(b apitypes.SignedBundle, pub ed25519.PublicKey) ([]byte, error) {
	canon, err := b.SigningBytes()
	if err != nil {
		return nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(b.Signature)
	if err != nil {
		return nil, errors.New("helpers: invalid signature encoding")
	}
	if !ed25519.Verify(pub, canon, sig) {
		return nil, errors.New("helpers: fleet-config signature does not verify")
	}
	return canon, nil
}
