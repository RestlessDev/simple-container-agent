// SPDX-License-Identifier: Apache-2.0

package helpers

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// SignFleetConfig signs a fleet-config bundle (guide §17.1). It sets
// signed_by to keyID and computes the signature over the canonical JSON
// of the bundle with the signature field removed (signed_by stays and is
// signed). The returned SignedBundle carries the signature and the raw
// bytes, so it can be marshaled and verified.
func SignFleetConfig(b apitypes.FleetConfig, keyID string, key ed25519.PrivateKey) (apitypes.SignedBundle, error) {
	raw, err := json.Marshal(b)
	if err != nil {
		return apitypes.SignedBundle{}, err
	}
	sb := apitypes.SignedBundle{
		FleetConfig: b,
		SignedBy:    keyID,
		Raw:         raw,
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
