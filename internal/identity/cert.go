// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

// newTLSCertificate creates a self-signed Ed25519 certificate for the API
// server: not a CA, DigitalSignature only, ServerAuth EKU, SANs for
// localhost. The serial is 128 random bits from rnd. The certificate is
// stable for the lifetime of the key: clients pin the SPKI and skip
// hostname verification (guide §5.6), so the pin never changes.
func newTLSCertificate(rnd io.Reader, clk sys.Clock, priv ed25519.PrivateKey) (tls.Certificate, error) {
	serial := make([]byte, 16)
	if _, err := io.ReadFull(rnd, serial); err != nil {
		return tls.Certificate{}, err
	}
	serial[0] &= 0x7f // keep the serial positive
	now := clk.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          new(big.Int).SetBytes(serial),
		Subject:               pkix.Name{CommonName: "scagent"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	pub := priv.Public().(ed25519.PublicKey)
	der, err := x509.CreateCertificate(rnd, tmpl, tmpl, pub, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, nil
}

// marshalCertPEM encodes der as a PEM certificate block.
func marshalCertPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// parseCertPEM decodes a PEM certificate block and parses it. The
// PrivateKey is left nil; the caller sets it from tls.key.
func parseCertPEM(b []byte) (tls.Certificate, error) {
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return tls.Certificate{}, errors.New("identity: tls.crt is not a PEM certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{block.Bytes}, Leaf: leaf}, nil
}
