// SPDX-License-Identifier: Apache-2.0

package selfupdate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

func TestValidate_NamesTheParameter(t *testing.T) {
	u, _, _, _, sha := newTestUpdater(t, "0.1.0")
	u.AllowInsecureEndpoint = false
	good := Request{Version: "0.2.0", URL: "https://github.com/x", SHA256: sha}
	if err := u.Validate(good); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		change func(*Request)
		param  string
	}{
		{func(r *Request) { r.Version = "" }, "version"},
		{func(r *Request) { r.Version = "1.0/../x" }, "version"},
		{func(r *Request) { r.Version = "latest" }, "version"},
		{func(r *Request) { r.Version = "2.0.0" }, "version"}, // a major jump
		{func(r *Request) { r.Version = "0.0.9" }, "version"},
		{func(r *Request) { r.URL = "https://github.com/%zz" }, "url"},
		{func(r *Request) { r.URL = "http://github.com/x" }, "url"},
		{func(r *Request) { r.URL = "https://evilgithub.com/x" }, "url"},
		{func(r *Request) { r.SHA256 = "abc" }, "sha256"},
		{func(r *Request) { r.SHA256 = strings.Repeat("AB", 32) }, "sha256"},
		{func(r *Request) { r.SHA256 = strings.Repeat("xy", 32) }, "sha256"},
	} {
		req := good
		c.change(&req)
		var bad *ErrInvalidRequest
		if err := u.Validate(req); !errors.As(err, &bad) || bad.Parameter != c.param || !strings.Contains(err.Error(), c.param) {
			t.Errorf("%+v: %v, want an error about %s", req, err, c.param)
		}
	}
	u.AllowInsecureEndpoint = true
	if err := u.Validate(Request{Version: "0.2.0", URL: "ftp://github.com/x", SHA256: sha}); err == nil {
		t.Error("ftp was accepted")
	}
	if _, err := u.Update(context.Background(), Request{}); err == nil {
		t.Error("Update accepted an empty request")
	}
	for host, want := range map[string]bool{"github.com": true, "objects.githubusercontent.com": true, "mirror.example.com": true, "example.org": false} {
		if got := hostAllowed(host, nil, []string{"https://example.com"}); got != want {
			t.Errorf("hostAllowed(%s) = %v", host, got)
		}
	}
}

func TestVerifyReleaseSignature_BadSignatures(t *testing.T) {
	pub, _ := testKeys(t)
	for _, sig := range []string{"", "%", base64.StdEncoding.EncodeToString(make([]byte, 64))} {
		if err := VerifyReleaseSignature([]ed25519.PublicKey{nil, pub}, "1", "00", sig); err == nil {
			t.Errorf("signature %q was accepted", sig)
		}
	}
	if parsePub("%") != nil || sample(" \n\n") != "" {
		t.Error("a broken key file must give no key")
	}
}

// tarball builds a tar.gz with one file.
func tarball(t *testing.T, name string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := errors.Join(
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: 3}),
		func() error { _, err := tw.Write([]byte("bin")); return err }(),
		tw.Close(), gz.Close(),
	); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Whatever goes wrong, the old binary keeps running and the staging
// directory is gone.
func TestUpdate_FailuresKeepTheOldBinary(t *testing.T) {
	good := tarball(t, "scagent")
	blocked := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		body   []byte
		status int
		change func(*Updater, *fakeRunner)
		want   string
	}{
		"not found":        {good, 404, nil, "download"},
		"not gzip":         {[]byte("x"), 200, nil, "extract"},
		"truncated":        {good[:len(good)/2], 200, nil, "extract"},
		"no binary inside": {tarball(t, "README"), 200, nil, "no scagent binary"},
		"does not start": {good, 200, func(u *Updater, _ *fakeRunner) {
			u.Run = func(context.Context, sys.Cmd) (sys.Result, error) {
				return sys.Result{}, errors.New("exec format error")
			}
		}, "exec format error"},
		"swap not recorded": {good, 200, func(u *Updater, _ *fakeRunner) {
			u.OnSwapped = func() error { return errors.New("disk full") }
		}, "disk full"},
		"operations never finish": {good, 200, func(u *Updater, r *fakeRunner) {
			r.inFlight, u.WaitInFlightTimeout = 1, time.Millisecond
		}, "in-flight"},
		"staging blocked": {good, 200, func(u *Updater, _ *fakeRunner) {
			u.StagingDir = filepath.Join(blocked, "sub")
		}, "not a directory"},
	} {
		t.Run(name, func(t *testing.T) {
			pub, priv := testKeys(t)
			u, runner, _, _, _ := newTestUpdater(t, "0.1.0")
			u.ExtraKeys, u.AllowedHosts = [][]byte{pub, []byte("short")}, []string{"127.0.0.1"}
			rolledBack := false
			u.OnRollback = func() { rolledBack = true }
			if c.change != nil {
				c.change(u, runner)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(c.status)
				_, _ = w.Write(c.body)
			}))
			defer srv.Close()
			sum := sha256.Sum256(c.body)
			sha := hex.EncodeToString(sum[:])
			_, err := u.Update(context.Background(), Request{
				Version: "0.2.0", URL: srv.URL, SHA256: sha, Signature: signRelease(t, priv, "0.2.0", sha),
			})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want %q", err, c.want)
			}
			if b, _ := os.ReadFile(u.binPath()); string(b) != "old binary" {
				t.Errorf("the binary is now %q", b)
			}
			if swapped := name == "swap not recorded" || name == "operations never finish"; rolledBack != swapped {
				t.Errorf("rolled back = %v, want %v", rolledBack, swapped)
			}
			if _, err := os.Stat(u.staging()); err == nil {
				t.Error("the staging directory was left behind")
			}
			if runner.draining || runner.restartCalls != 0 {
				t.Errorf("draining %v, %d restarts", runner.draining, runner.restartCalls)
			}
		})
	}
}

func TestUpdate_LostPreviousBinaryIsReported(t *testing.T) {
	pub, priv := testKeys(t)
	u, _, _, path, sha := newTestUpdater(t, "0.1.0")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	u.ExtraKeys, u.AllowedHosts = [][]byte{pub}, []string{"127.0.0.1"}
	u.OnSwapped = func() error {
		_ = os.Remove(u.binPath() + ".prev")
		return errors.New("disk full")
	}
	_, err = u.Update(context.Background(), Request{Version: "0.2.0", URL: srv.URL, SHA256: sha, Signature: signRelease(t, priv, "0.2.0", sha)})
	if err == nil || !strings.Contains(err.Error(), "restoring the previous binary") {
		t.Errorf("err = %v, want it to say that the rollback failed", err)
	}
}

func TestDefaults(t *testing.T) {
	u := &Updater{}
	if u.staging() != "/var/tmp/scagent" || u.binPath() != "/usr/local/bin/scagent" || u.waitInFlightTimeout() != time.Minute {
		t.Errorf("defaults: %s, %s, %v", u.staging(), u.binPath(), u.waitInFlightTimeout())
	}
	if got := (&Updater{BinDir: "/opt"}).binPath(); got != "/opt/scagent" {
		t.Errorf("binPath = %s", got)
	}
	if res, err := u.run(context.Background(), sys.Cmd{Name: "true"}); err != nil || res.ExitCode != 0 {
		t.Errorf("true = %+v, %v", res, err)
	}
	if u.restart(context.Background()) == nil {
		t.Error("a restart without any mechanism: no error")
	}
	r := &fakeRunner{curVersion: "dev"}
	u.Runner = r
	if err := u.restart(context.Background()); err != nil || r.restartCalls != 1 {
		t.Errorf("restart = %v, %d calls", err, r.restartCalls)
	}
	if err := u.checkDirection("9.0.0", false); err != nil {
		t.Errorf("a development build must accept any version: %v", err)
	}
}

func TestHTTPClient_Redirects(t *testing.T) {
	u := &Updater{AllowedHosts: []string{"127.0.0.1"}}
	var target string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target, http.StatusFound) }))
	defer srv.Close()
	for to, want := range map[string]string{"http://example.invalid/": "disallowed host", srv.URL: "too many redirects"} {
		target = to
		if err := u.downloadFile(context.Background(), srv.URL, filepath.Join(t.TempDir(), "x")); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("redirect to %s: %v, want %q", to, err, want)
		}
	}
	if err := u.downloadFile(context.Background(), "http://bad host", ""); err == nil {
		t.Error("a bad URL: no error")
	}
}

func TestDrainAndWait_Cancelled(t *testing.T) {
	u := &Updater{Runner: &fakeRunner{inFlight: 1}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := u.drainAndWait(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}

func TestAtomicSwap_Failures(t *testing.T) {
	dir := t.TempDir()
	bin, next := filepath.Join(dir, "scagent"), filepath.Join(dir, "download")
	if err := atomicSwap(next, bin); err == nil {
		t.Error("a missing new binary: no error")
	}
	if err := os.WriteFile(next, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := atomicSwap(next, filepath.Join(dir, "missing", "scagent")); err == nil {
		t.Error("a missing bin directory: no error")
	}
	// The first install has no old binary to keep.
	if err := atomicSwap(next, bin); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(bin + ".prev"); err == nil {
		t.Error("a previous binary out of nowhere")
	}
	// An old binary that cannot be moved away stays.
	if err := os.MkdirAll(filepath.Join(bin+".prev", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := atomicSwap(next, bin); err == nil {
		t.Error("a blocked .prev: no error")
	}
	if b, err := os.ReadFile(bin); err != nil || string(b) != "new" {
		t.Errorf("binary = %q, %v", b, err)
	}
	if _, err := os.Stat(bin + ".new"); err == nil {
		t.Error("temporary copy left behind")
	}
	if _, err := fileSHA256(filepath.Join(dir, "missing")); err == nil {
		t.Error("checksum of a missing file: no error")
	}
	if err := extractBin(filepath.Join(dir, "missing"), bin); err == nil {
		t.Error("extracting a missing file: no error")
	}
}

func TestRollback_Failures(t *testing.T) {
	dir := t.TempDir()
	if err := Rollback(dir); err == nil {
		t.Error("nothing to restore: no error")
	}
	if err := os.WriteFile(filepath.Join(dir, "scagent.prev"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "scagent", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Rollback(dir); err == nil {
		t.Error("a blocked target: no error")
	}
}
