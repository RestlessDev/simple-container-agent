// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"crypto/x509"
	"net"
	"testing"
	"time"
)

func TestCert_Properties(t *testing.T) {
	clk := testClock()
	id, _, err := LoadOrCreate(t.TempDir(), seeded(42), clk)
	if err != nil {
		t.Fatalf("LoadOrCreate: %v", err)
	}
	cert := id.TLS.Leaf
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		t.Fatalf("cert is not self-signed: %v", err)
	}
	if cert.PublicKeyAlgorithm != x509.Ed25519 {
		t.Fatalf("public key algorithm: got %v, want Ed25519", cert.PublicKeyAlgorithm)
	}
	if cert.SignatureAlgorithm != x509.PureEd25519 {
		t.Fatalf("signature algorithm: got %v, want PureEd25519", cert.SignatureAlgorithm)
	}
	if cert.IsCA {
		t.Fatalf("cert must not be a CA")
	}
	if cert.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Fatalf("key usage: got %v, want DigitalSignature", cert.KeyUsage)
	}
	foundServerAuth := false
	for _, eku := range cert.ExtKeyUsage {
		if eku == x509.ExtKeyUsageServerAuth {
			foundServerAuth = true
		}
	}
	if !foundServerAuth {
		t.Fatalf("ExtKeyUsage must contain ServerAuth")
	}
	foundLocalhost := false
	for _, dns := range cert.DNSNames {
		if dns == "localhost" {
			foundLocalhost = true
		}
	}
	if !foundLocalhost {
		t.Fatalf("SANs must include localhost")
	}
	foundLoopback := false
	for _, ip := range cert.IPAddresses {
		if ip.Equal(net.ParseIP("127.0.0.1")) {
			foundLoopback = true
		}
	}
	if !foundLoopback {
		t.Fatalf("SANs must include 127.0.0.1")
	}
	now := clk.Now()
	if !cert.NotBefore.Equal(now.Add(-time.Hour)) {
		t.Fatalf("NotBefore: got %v, want %v", cert.NotBefore, now.Add(-time.Hour))
	}
	if !cert.NotAfter.Equal(now.AddDate(10, 0, 0)) {
		t.Fatalf("NotAfter: got %v, want %v", cert.NotAfter, now.AddDate(10, 0, 0))
	}
}
