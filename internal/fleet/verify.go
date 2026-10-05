// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Verify checks the bundle's Ed25519 signature over its canonical JSON
// (guide §17.1). The signing key is the CP key named by signed_by in
// the current KeySet; it must exist and have role admin. The signature
// is base64url.
func Verify(b apitypes.SignedBundle, keys *sign.KeySet) error {
	if b.SignedBy == "" {
		return errors.New("fleet: bundle has no signed_by")
	}
	if b.Signature == "" {
		return ErrNoSignature
	}
	pk, ok := keys.Lookup(b.SignedBy)
	if !ok {
		return &unknownKeyError{id: b.SignedBy}
	}
	if pk.Role != sign.RoleAdmin {
		return fmt.Errorf("fleet: signed_by %q is not an admin key", b.SignedBy)
	}
	sig, err := base64.RawURLEncoding.DecodeString(b.Signature)
	if err != nil {
		return fmt.Errorf("fleet: signature is not base64url: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("fleet: signature length %d, want %d", len(sig), ed25519.SignatureSize)
	}
	canon, err := Canonical(b)
	if err != nil {
		return fmt.Errorf("fleet: canonical: %w", err)
	}
	if !ed25519.Verify(pk.Pub, canon, sig) {
		return errors.New("fleet: signature does not verify")
	}
	return nil
}

// unknownKeyError is returned when signed_by names a key that is not in
// the current KeySet (details.reason: unknown_key).
type unknownKeyError struct{ id string }

func (e *unknownKeyError) Error() string { return "fleet: signed_by " + e.id + " is not a pinned key" }

// Sign signs a bundle with the given admin key, setting signed_by and
// signature (used by tests and by the CP-side tooling of tasks 39/40).
func Sign(b *apitypes.SignedBundle, priv ed25519.PrivateKey, keyID string) error {
	b.SignedBy = keyID
	b.Signature = ""
	canon, err := Canonical(*b)
	if err != nil {
		return err
	}
	b.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, canon))
	return nil
}
