// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"crypto/ed25519"
	"crypto/x509"
	"testing"
)

// TestSPKIPin_KnownAnswer pins the wire form of the SPKI pin. The value
// was computed with a fixed seed and verified with
//
//	openssl x509 -in tls.crt -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum
//
// which yields d520c441875be1ac1b65301d32d37d6ec1fcf478cb93071378604bdfcb769ef5.
func TestSPKIPin_KnownAnswer(t *testing.T) {
	id, _, err := LoadOrCreate(t.TempDir(), seeded(42), testClock())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	const want = "sha256:d520c441875be1ac1b65301d32d37d6ec1fcf478cb93071378604bdfcb769ef5"
	if id.CertPin != want {
		t.Fatalf("pin: got %s, want %s", id.CertPin, want)
	}
}

// TestSPKIPin_StableAcrossCertRegeneration: the pin is over the SPKI, not
// the whole certificate, so a new certificate with the same key (a new
// serial, a new validity window) has the same pin.
func TestSPKIPin_StableAcrossCertRegeneration(t *testing.T) {
	clk := testClock()
	id, _, err := LoadOrCreate(t.TempDir(), seeded(42), clk)
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	tlsPriv := id.TLS.PrivateKey.(ed25519.PrivateKey)
	// A different rnd gives a different serial; a different clock gives a
	// different validity window.
	regenerated, err := newTLSCertificate(seeded(1234), testClock(), tlsPriv)
	if err != nil {
		t.Fatalf("newTLSCertificate: %v", err)
	}
	if string(id.TLS.Certificate[0]) == string(regenerated.Certificate[0]) {
		t.Fatalf("test setup: certificates must differ")
	}
	if got := SPKIPin(regenerated.Leaf); got != id.CertPin {
		t.Fatalf("pin changed across regeneration: %s vs %s", got, id.CertPin)
	}
}

func TestPinFromPublicKey_MatchesSPKIPin(t *testing.T) {
	id, _, err := LoadOrCreate(t.TempDir(), seeded(42), testClock())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	got, err := PinFromPublicKey(id.TLS.Leaf.PublicKey)
	if err != nil {
		t.Fatalf("PinFromPublicKey: %v", err)
	}
	if got != id.CertPin {
		t.Fatalf("PinFromPublicKey: got %s, want %s", got, id.CertPin)
	}
}

func TestSPKIPin_IsSHA256OfRawSPKI(t *testing.T) {
	id, _, err := LoadOrCreate(t.TempDir(), seeded(42), testClock())
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	// The pin must be the hash of RawSubjectPublicKeyInfo, not of the
	// whole DER certificate.
	der := id.TLS.Certificate[0]
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(parsed.RawSubjectPublicKeyInfo) == len(der) {
		t.Fatalf("test setup: SPKI and cert DER must differ in length")
	}
}
