// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
)

// SPKIPin returns the SPKI SHA-256 pin of cert in the wire form
// "sha256:<64 hex>" (guide §4.1, §5.3). The pin is over the
// SubjectPublicKeyInfo, not the whole certificate, so it is stable across
// certificate regeneration with the same key.
func SPKIPin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// PinFromPublicKey returns the SPKI SHA-256 pin of a public key in the
// wire form "sha256:<64 hex>".
func PinFromPublicKey(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
