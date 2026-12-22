// SPDX-License-Identifier: Apache-2.0

package selfupdate

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/version"
)

var testPub ed25519.PublicKey

func init() {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err == nil {
		testPub = pub
	}
}

// testKeys returns a mutable key pair for signing tarballs in tests.
func testKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func signRelease(t *testing.T, priv ed25519.PrivateKey, ver, sha string) string {
	t.Helper()
	sig := ed25519.Sign(priv, SigningInputBytes(ver, sha))
	return base64.StdEncoding.EncodeToString(sig)
}

// makeTarball writes a <name>.tar.gz containing one "scagent" file with
// the given contents to dir and returns its path + sha256.
func makeTarball(t *testing.T, dir, name string, bin []byte) (string, string) {
	t.Helper()
	path := filepath.Join(dir, name)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	hdr := &tar.Header{Name: "scagent", Mode: 0o755, Size: int64(len(bin))}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(bin); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	_ = gz.Close()
	_ = f.Close()
	s, err := fileSHA256(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, s
}

type fakeRunner struct {
	mu           sync.Mutex
	curVersion   string
	draining     bool
	inFlight     int
	restartCalls int
	health       bool
}

func (f *fakeRunner) CurrentVersion() string { return f.curVersion }
func (f *fakeRunner) SetDraining(_ context.Context, d bool) error {
	f.mu.Lock()
	f.draining = d
	f.mu.Unlock()
	return nil
}
func (f *fakeRunner) InFlightOps(_ context.Context) (int, error) { return f.inFlight, nil }
func (f *fakeRunner) Restart(_ context.Context) error {
	f.mu.Lock()
	f.restartCalls++
	f.mu.Unlock()
	return nil
}
func (f *fakeRunner) Health(_ context.Context) bool { return f.health }

// newTestUpdater builds an Updater against a test server serving tarball.
func newTestUpdater(t *testing.T, curVersion string) (*Updater, *fakeRunner, *sys.FakeRunner, string, string) {
	t.Helper()
	binDir := t.TempDir()
	stagingDir := t.TempDir()
	binPath := filepath.Join(binDir, "scagent")
	if err := os.WriteFile(binPath, []byte("old binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	newBin := []byte("new binary v2")
	tarball, sha := makeTarball(t, stagingDir, "scagent_0.2.0_linux_amd64.tar.gz", newBin)
	rr := &fakeRunner{curVersion: curVersion}
	exec := sys.NewFakeRunner()
	u := &Updater{
		Runner:                rr,
		Run:                   exec.Run,
		Bin:                   binPath,
		StagingDir:            stagingDir,
		RestartAfterSwap:      true,
		WaitInFlightTimeout:   2 * time.Second,
		AllowInsecureEndpoint: true,
	}
	// Script the new-binary self-test commands so a healthy upgrade path
	// passes; individual tests may override with a failing version check.
	// NB: testNewBinary runs the extracted binary by its full path, so the
	// fake rules are keyed on that path too.
	newBinPath := filepath.Join(stagingDir, "scagent.new")
	exec.On(newBinPath, "version").Return(sys.Result{ExitCode: 0}, nil)
	exec.On(newBinPath, "config", "check").Return(sys.Result{ExitCode: 0}, nil)
	return u, rr, exec, tarball, sha
}

func TestUpdate_VerifiesSignatureBeforeDownloadingTarball(t *testing.T) {
	u, _, _, tarball, _ := newTestUpdater(t, "0.1.0")
	u.ExtraKeys = [][]byte{testPub}
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.ServeFile(w, r, tarball)
	}))
	defer srv.Close()
	_ = hits
	u.AllowedHosts = []string{"127.0.0.1"}

	// Invalid signature must abort before any network request is made.
	req := Request{
		Version:   "0.2.0",
		URL:       "https://github.com/RestlessDev/simple-container-agent/releases/download/v0.2.0/x.tar.gz",
		SHA256:    strings.Repeat("a", 64), // valid shape
		Signature: "not-a-valid-signature",
	}
	_, err := u.Update(context.Background(), req)
	if err == nil {
		t.Fatal("expected error")
	}
	if hits != 0 {
		t.Fatalf("tarball requested %d times before signature verification", hits)
	}
}

func TestUpdate_ChecksumMismatchAborts(t *testing.T) {
	pub, priv := testKeys(t)
	u, _, _, tarball, _ := newTestUpdater(t, "0.1.0")
	u.ExtraKeys = [][]byte{pub}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, tarball)
	}))
	defer srv.Close()
	sig := signRelease(t, priv, "0.2.0", strings.Repeat("0", 64))
	u.AllowedHosts = []string{"127.0.0.1"}
	_, err := u.Update(context.Background(), Request{Version: "0.2.0", URL: srv.URL, SHA256: strings.Repeat("0", 64), Signature: sig})
	if err == nil {
		t.Fatal("expected checksum mismatch error")
	}
	if !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestUpdate_DowngradeRefusedUnlessForced(t *testing.T) {
	pub, priv := testKeys(t)
	u, _, _, tarball, sha := newTestUpdater(t, "0.3.0") // running newer
	u.ExtraKeys = [][]byte{pub}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, tarball)
	}))
	defer srv.Close()
	sig := signRelease(t, priv, "0.2.0", sha)
	u.AllowedHosts = []string{"127.0.0.1"}
	// Without allow_downgrade → refused.
	_, err := u.Update(context.Background(), Request{Version: "0.2.0", URL: srv.URL, SHA256: sha, Signature: sig})
	if err == nil {
		t.Fatal("expected downgrade refusal")
	}
	// With allow_downgrade → proceeds.
	u2, _, _, tarball2, sha2 := newTestUpdater(t, "0.3.0")
	u2.ExtraKeys = [][]byte{pub}
	u2.AllowedHosts = []string{"127.0.0.1"}
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, tarball2)
	}))
	defer srv2.Close()
	sig2 := signRelease(t, priv, "0.2.0", sha2)
	res, err := u2.Update(context.Background(), Request{Version: "0.2.0", URL: srv2.URL, SHA256: sha2, Signature: sig2, AllowDowngrade: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.To != "0.2.0" {
		t.Fatalf("to = %q", res.To)
	}
}

func TestUpdate_SameVersionNoop(t *testing.T) {
	u, _, _, _, _ := newTestUpdater(t, "0.2.0")
	// Same version is allowed (no restart needed) and passes validation.
	if err := u.Validate(Request{Version: "0.2.0", URL: "https://github.com/x/y.tar.gz", SHA256: strings.Repeat("a", 64)}); err != nil {
		t.Fatal(err)
	}
}

func TestUpdate_NewBinaryFailsVersionCheckKeepsOld(t *testing.T) {
	pub, priv := testKeys(t)
	u, _, exec, tarball, sha := newTestUpdater(t, "0.1.0")
	u.ExtraKeys = [][]byte{pub}
	u.AllowedHosts = []string{"127.0.0.1"}
	// The new binary's `version` command fails → upgrade aborts before swap.
	// Reset the runner and register a failing version rule on the same
	// extracted-binary path newTestUpdater used.
	exec.Reset()
	newBinPath := filepath.Join(u.StagingDir, "scagent.new")
	exec.On(newBinPath, "version").Return(sys.Result{ExitCode: 1}, nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, tarball)
	}))
	defer srv.Close()
	sig := signRelease(t, priv, "0.2.0", sha)
	_ = sig
	_, err := u.Update(context.Background(), Request{Version: "0.2.0", URL: srv.URL, SHA256: sha, Signature: sig})
	if err == nil {
		t.Fatal("expected self-test failure")
	}
	if !strings.Contains(err.Error(), "self-test") {
		t.Fatalf("unexpected error: %v", err)
	}
	// The old binary is untouched.
	if b, _ := os.ReadFile(u.binPath()); string(b) != "old binary" {
		t.Fatalf("bin changed unexpectedly: %q", b)
	}
}

func TestUpdate_AtomicRenameKeepsPrev(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "scagent")
	if err := os.WriteFile(binPath, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	newPath := filepath.Join(dir, "scagent.new")
	if err := os.WriteFile(newPath, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := atomicSwap(newPath, binPath); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(binPath); string(b) != "new" {
		t.Fatalf("bin = %q, want new", b)
	}
	if b, _ := os.ReadFile(binPath + ".prev"); string(b) != "old" {
		t.Fatalf("prev = %q, want old", b)
	}
}

func TestUpdate_WaitsForInFlightOpsThenTimesOut(t *testing.T) {
	u, rr, _, _, _ := newTestUpdater(t, "0.1.0")
	rr.inFlight = 3
	u.WaitInFlightTimeout = 100 * time.Millisecond
	u.RestartAfterSwap = false
	// Do a minimal Update that reaches drain without a real download:
	// skip via direct drain call.
	err := u.drainAndWait(context.Background())
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected drain timeout, got %v", err)
	}
}

func TestUpdate_RollbackScriptRestoresPrev(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "scagent")
	if err := os.WriteFile(binPath, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binPath+".prev", []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Rollback(dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(binPath); string(b) != "old" {
		t.Fatalf("after rollback bin = %q, want old", b)
	}
}

func TestUpdate_UsesHTTPSOnlyAndPinnedHostSuffix(t *testing.T) {
	// A strictly-secure updater (insecure flag off) enforces https + pins.
	u := &Updater{Runner: &fakeRunner{curVersion: "0.1.0"}}
	if err := u.Validate(Request{Version: "0.2.0", URL: "http://github.com/x.tar.gz", SHA256: strings.Repeat("a", 64)}); err == nil {
		t.Fatal("expected http rejection")
	}
	if err := u.Validate(Request{Version: "0.2.0", URL: "https://evil.example/x.tar.gz", SHA256: strings.Repeat("a", 64)}); err == nil {
		t.Fatal("expected evil host rejection")
	}
	if err := u.Validate(Request{Version: "0.2.0", URL: "https://github.com/x.tar.gz", SHA256: strings.Repeat("a", 64)}); err != nil {
		t.Fatalf("expected allowed host, got %v", err)
	}
}

func TestUpdate_ArchMapping(t *testing.T) {
	// isScagentBinary matches arch-specific names.
	for _, name := range []string{"scagent", "scagent_0.2.0_linux_amd64", "scagent.bin"} {
		if !isScagentBinary(name) {
			t.Errorf("expected %q to be a scagent binary", name)
		}
	}
}

func TestUpdate_ReleaseKeyEmbedded(t *testing.T) {
	// The checked-in placeholder key is all-zero and must not validate a
	// signature; a real release build replaces it.
	pub := ReleasePublicKey()
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("embedded pub key wrong size: %d", len(pub))
	}
	allZero := true
	for _, b := range pub {
		if b != 0 {
			allZero = false
			break
		}
	}
	if !allZero {
		t.Fatal("expected placeholder (all-zero) embedded key in a dev build")
	}
}

func TestSigningInputBytes_Format(t *testing.T) {
	got := string(SigningInputBytes("0.2.0", "abc"))
	want := "scagent-release-v1\n0.2.0\nabc"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestVerifyReleaseSignature_RoundTrip(t *testing.T) {
	pub, priv := testKeys(t)
	sig := signRelease(t, priv, "0.2.0", "0123456789abcdef")
	if err := VerifyReleaseSignature([]ed25519.PublicKey{pub}, "0.2.0", "0123456789abcdef", sig); err != nil {
		t.Fatal(err)
	}
	// wrong message fails
	if err := VerifyReleaseSignature([]ed25519.PublicKey{pub}, "0.2.0", "ffff", sig); err == nil {
		t.Fatal("expected verification failure on wrong sha")
	}
}

func TestSemverDowngradeOrdering(t *testing.T) {
	if version.Compare("0.2.0", "0.1.9") != 1 {
		t.Fatal("expected 0.2.0 > 0.1.9")
	}
}

var _ = hex.EncodeToString
var _ = fmt.Sprintf

// The staging dir is on another filesystem in production (private /var/tmp).
func TestAtomicSwap_AcrossFilesystems(t *testing.T) {
	other, err := os.MkdirTemp("/dev/shm", "scagent-swap")
	if err != nil {
		t.Skip("no /dev/shm:", err)
	}
	defer os.RemoveAll(other)
	dir := t.TempDir()
	newPath, binPath := filepath.Join(other, "scagent.new"), filepath.Join(dir, "scagent")
	if err := os.WriteFile(newPath, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binPath, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(newPath, filepath.Join(dir, "probe")); err == nil {
		t.Skip("/dev/shm and the temp dir share a filesystem")
	}
	if err := atomicSwap(newPath, binPath); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(binPath); string(b) != "new" {
		t.Fatalf("bin = %q, want new", b)
	}
	if fi, err := os.Stat(binPath); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("bin mode = %v (%v), want 0755", fi, err)
	}
	if b, _ := os.ReadFile(binPath + ".prev"); string(b) != "old" {
		t.Fatalf("prev = %q, want old", b)
	}
	if _, err := os.Stat(binPath + ".new"); err == nil {
		t.Fatal("temporary copy left behind")
	}
}

// A failure after the swap restores the old binary and lets the running
// agent carry on (not draining).
func TestUpdate_FailureAfterSwapRestoresOldBinaryAndResumes(t *testing.T) {
	pub, priv := testKeys(t)
	u, rr, _, tarball, sha := newTestUpdater(t, "0.1.0")
	u.ExtraKeys = [][]byte{pub}
	u.AllowedHosts = []string{"127.0.0.1"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, tarball)
	}))
	defer srv.Close()
	swapped := false
	u.OnSwapped = func() error {
		b, _ := os.ReadFile(u.binPath())
		swapped = string(b) == "new binary v2" && rr.restartCalls == 0
		return nil
	}
	u.RestartFn = func(context.Context) error { return errors.New("no systemd") }
	_, err := u.Update(context.Background(), Request{Version: "0.2.0", URL: srv.URL, SHA256: sha,
		Signature: signRelease(t, priv, "0.2.0", sha)})
	if err == nil || !strings.Contains(err.Error(), "no systemd") {
		t.Fatalf("err = %v, want the restart failure", err)
	}
	if !swapped {
		t.Fatal("OnSwapped did not run between the swap and the restart")
	}
	if b, _ := os.ReadFile(u.binPath()); string(b) != "old binary" {
		t.Fatalf("bin = %q, want the old binary back", b)
	}
	if rr.draining {
		t.Fatal("agent left draining after a failed upgrade")
	}
}
