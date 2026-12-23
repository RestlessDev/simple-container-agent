// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// keygenCmd implements `scactl keygen --dir DIR`: generate a client
// cert/key and an Ed25519 signing key for direct-admin mode, and print
// the public parts for the agent's local cp_keys. Files are written
// 0600; the command is idempotent (existing files are left alone).
func keygenCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "directory to write the keys into")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(stderr, "keygen: --dir is required")
		return 2
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		fmt.Fprintf(stderr, "keygen: mkdir: %v\n", err)
		return 1
	}

	// One Ed25519 keypair serves as both the TLS client key and the
	// request signing key: the agent's mTLS check pins the cert's
	// Ed25519 public key, and request signing uses the same key.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Fprintf(stderr, "keygen: generate: %v\n", err)
		return 1
	}

	// Client certificate (self-signed; the agent ignores expiry and
	// trusts only the pinned public key, guide §7.1).
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		fmt.Fprintf(stderr, "keygen: serial: %v\n", err)
		return 1
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "scactl"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		fmt.Fprintf(stderr, "keygen: cert: %v\n", err)
		return 1
	}

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		fmt.Fprintf(stderr, "keygen: marshal key: %v\n", err)
		return 1
	}

	files := map[string][]byte{
		"client.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}),
		"client.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}),
		"sign.key":   pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}),
	}
	for name, data := range files {
		path := filepath.Join(*dir, name)
		if _, err := os.Stat(path); err == nil {
			continue // idempotent: leave existing files alone
		}
		if err := writeFile0600(path, data); err != nil {
			fmt.Fprintf(stderr, "keygen: %s: %v\n", name, err)
			return 1
		}
	}

	// Print the public parts for the agent's local cp_keys. They
	// belong to the key on disk, which may be older than this run.
	signKey, _, err := loadSignKey(*dir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "keygen: %v\n", err)
		return 1
	}
	pub = signKey.Public().(ed25519.PublicKey)
	fmt.Fprintf(stdout, "key_id: %s\n", base64.RawURLEncoding.EncodeToString(pub))
	fmt.Fprintf(stdout, "ed25519: %s\n", base64.StdEncoding.EncodeToString(pub))
	fmt.Fprintf(stdout, "role: admin\n")
	fmt.Fprintf(stdout, "files: %s\n", *dir)
	return 0
}

// writeFile0600 writes data to path with mode 0600, atomically.
func writeFile0600(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
