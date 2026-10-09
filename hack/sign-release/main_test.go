// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/selfupdate"
)

// TestSignRelease_RoundTrip signs a tarball with a throwaway key via the
// real sign-release path and verifies the result with the agent's
// selfupdate verifier (task 46 Part B).
func TestSignRelease_RoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	tarball := filepath.Join(dir, "scagent_linux_amd64.tar.gz")
	if err := os.WriteFile(tarball, []byte("fake release bytes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(dir, "release.key")
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(der)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SCA_RELEASE_KEY_FILE", keyFile)
	t.Setenv("SCA_RELEASE_KEY", "")

	version := "9.9.9-test"
	if rc := runSign(version, tarball); rc != 0 {
		t.Fatalf("runKeygen/runSign rc = %d, want 0", rc)
	}
	sigB64, err := os.ReadFile(tarball + ".sig")
	if err != nil {
		t.Fatalf("reading .sig: %v", err)
	}
	b, err := os.ReadFile(tarball)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if err := selfupdate.VerifyReleaseSignature([]ed25519.PublicKey{pub}, version, hex.EncodeToString(sum[:]), string(sigB64)); err != nil {
		t.Fatalf("verify with sign-release output: %v", err)
	}
	// Wrong version must fail.
	if err := selfupdate.VerifyReleaseSignature([]ed25519.PublicKey{pub}, "1.0.0", hex.EncodeToString(sum[:]), string(sigB64)); err == nil {
		t.Fatal("verification with a different version succeeded, want failure")
	}
	// Wrong key must fail.
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := selfupdate.VerifyReleaseSignature([]ed25519.PublicKey{other}, version, hex.EncodeToString(sum[:]), string(sigB64)); err == nil {
		t.Fatal("verification with a different key succeeded, want failure")
	}
}
