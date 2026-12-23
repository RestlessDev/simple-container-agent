// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

const pubPath = "internal/selfupdate/release-key.pub"

// stdout returns what fn prints.
func stdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	fn()
	os.Stdout = old
	_ = w.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func write(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// checkout enters an empty directory that has the layout keygen writes to,
// so no test can touch the repository's own key.
func checkout(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())
	write(t, pubPath, nil)
	t.Setenv("SCA_RELEASE_KEY", "")
	t.Setenv("SCA_RELEASE_KEY_FILE", "")
}

func TestRun_Usage(t *testing.T) {
	for _, args := range [][]string{nil, {"nope"}, {"sign"}, {"sign", "1.0.0"}, {"verify", "1.0.0"}} {
		if rc := run(args); rc != 2 {
			t.Errorf("run(%q) = %d, want 2", args, rc)
		}
	}
}

func TestRun_KeygenSignVerify(t *testing.T) {
	checkout(t)
	var rc int
	out := stdout(t, func() { rc = run([]string{"keygen"}) })
	m := regexp.MustCompile(`SCA_RELEASE_KEY=(\S+)`).FindStringSubmatch(out)
	if rc != 0 || m == nil {
		t.Fatalf("keygen: rc = %d, key printed: %v", rc, m != nil)
	}
	t.Setenv("SCA_RELEASE_KEY", m[1])

	// verify also accepts the key committed next to the tarball's release
	// directory.
	tarball := filepath.Join("a", "b", "rel.tar.gz")
	write(t, tarball, []byte("release"))
	verify := func(args ...string) (rc int) {
		_ = stdout(t, func() { rc = run(append([]string{"verify"}, args...)) })
		return rc
	}
	if rc := verify("1.0.0", tarball); rc != 1 {
		t.Fatalf("verify without a signature = %d, want 1", rc)
	}
	_ = stdout(t, func() { rc = run([]string{"sign", "1.0.0", tarball}) })
	if rc != 0 {
		t.Fatalf("sign = %d", rc)
	}
	if rc := verify("1.0.0", tarball); rc != 0 {
		t.Fatalf("verify with the default <tarball>.sig = %d, want 0", rc)
	}
	if err := os.Rename(tarball+".sig", "elsewhere.sig"); err != nil {
		t.Fatal(err)
	}
	if rc := verify("1.0.0", tarball, "elsewhere.sig"); rc != 0 {
		t.Fatalf("verify with an explicit signature = %d, want 0", rc)
	}
	if rc := verify("1.0.1", tarball, "elsewhere.sig"); rc != 1 {
		t.Fatalf("verify of another version = %d, want 1", rc)
	}
	write(t, tarball, []byte("tampered"))
	if rc := verify("1.0.0", tarball, "elsewhere.sig"); rc != 1 {
		t.Fatalf("verify of a changed tarball = %d, want 1", rc)
	}
	if rc := verify("1.0.0", "missing.tar.gz"); rc != 1 {
		t.Fatalf("verify of a missing tarball = %d, want 1", rc)
	}
}

func TestRun_KeygenOutsideTheRepo(t *testing.T) {
	t.Chdir(t.TempDir())
	if rc := run([]string{"keygen"}); rc != 1 {
		t.Fatalf("rc = %d, want 1", rc)
	}
}

func TestSign_Failures(t *testing.T) {
	checkout(t)
	write(t, "rel.tar.gz", []byte("release"))
	sign := func(tarball string) int { return run([]string{"sign", "1.0.0", tarball}) }
	if rc := sign("rel.tar.gz"); rc != 1 {
		t.Errorf("without a key: rc = %d, want 1", rc)
	}
	t.Setenv("SCA_RELEASE_KEY_FILE", "missing")
	if rc := sign("rel.tar.gz"); rc != 1 {
		t.Errorf("missing key file: rc = %d, want 1", rc)
	}

	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string][]byte{
		"not a key":     []byte("bm90IGEga2V5"),
		"PEM, no key":   pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}),
		"not Ed25519":   []byte(base64.StdEncoding.EncodeToString(der)),
		"PEM, not Ed25": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
	} {
		write(t, "key", key)
		t.Setenv("SCA_RELEASE_KEY_FILE", "key")
		if rc := sign("rel.tar.gz"); rc != 1 {
			t.Errorf("%s: rc = %d, want 1", name, rc)
		}
	}

	t.Setenv("SCA_RELEASE_KEY_FILE", "")
	out := stdout(t, func() { _ = run([]string{"keygen"}) })
	t.Setenv("SCA_RELEASE_KEY", regexp.MustCompile(`SCA_RELEASE_KEY=(\S+)`).FindStringSubmatch(out)[1])
	if rc := sign("missing.tar.gz"); rc != 1 {
		t.Errorf("missing tarball: rc = %d, want 1", rc)
	}
	if err := os.Mkdir("rel.tar.gz.sig", 0o700); err != nil {
		t.Fatal(err)
	}
	if rc := sign("rel.tar.gz"); rc != 1 {
		t.Errorf("signature cannot be written: rc = %d, want 1", rc)
	}
}

func TestParseExtraKeys_Unusable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.pub")
	if parseExtraKeys(path) != nil {
		t.Error("missing file gave a key")
	}
	write(t, path, []byte("%"))
	if parseExtraKeys(path) != nil {
		t.Error("bad base64 gave a key")
	}
}
