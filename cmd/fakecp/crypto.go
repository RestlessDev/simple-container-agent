// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// sha256Sum returns the sha256 of b.
func sha256Sum(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

// writeFile0600 writes data to path with mode 0600, atomically.
func writeFile0600(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// selfSignedServerCert loads or creates a self-signed server certificate
// for the agent-facing HTTPS listener. extraIPs are additional IP SANs the
// cert must be valid for (e.g. the public URL host the agent uses to reach
// the CP when that host is not 127.0.0.1). It returns the certificate and
// its SPKI pin ("sha256:<64 hex>") for agents to verify the CP identity.
func selfSignedServerCert(dir string, extraIPs []net.IP) (tls.Certificate, string, error) {
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	var cert tls.Certificate
	if _, err := os.Stat(certPath); err == nil {
		var lerr error
		cert, lerr = tls.LoadX509KeyPair(certPath, keyPath)
		if lerr != nil {
			return tls.Certificate{}, "", lerr
		}
	} else {
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil {
			return tls.Certificate{}, "", err
		}
		tmpl := &x509.Certificate{
			SerialNumber: serial,
			Subject:      pkix.Name{CommonName: "fakecp"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames:     []string{"localhost"},
			IPAddresses:  append([]net.IP{net.ParseIP("127.0.0.1")}, extraIPs...),
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		if err := writeFile0600(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
			return tls.Certificate{}, "", err
		}
		if err := writeFile0600(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})); err != nil {
			return tls.Certificate{}, "", err
		}
		cert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, "", err
	}
	spki, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	sum := sha256.Sum256(spki)
	return cert, "sha256:" + hex.EncodeToString(sum[:]), nil
}
