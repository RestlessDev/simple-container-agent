// SPDX-License-Identifier: Apache-2.0

package app

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/selfupdate"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// stubDrainer records SetPaused calls.
type stubDrainer struct{ paused bool }

func (d *stubDrainer) SetPaused(p bool) { d.paused = p }
func (d *stubDrainer) Paused() bool     { return d.paused }

// testUpgradeKeys is a per-test release keypair. The production agent
// embeds the placeholder release key, so tests must go through
// ExtraKeys (operator-approved keys), exactly like a real operator
// approving a mirror's key.
type testUpgradeKeys struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newTestUpgradeKeys(t *testing.T) testUpgradeKeys {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testUpgradeKeys{pub: pub, priv: priv}
}

func (k testUpgradeKeys) sign(ver, sha string) string {
	return base64.StdEncoding.EncodeToString(
		ed25519.Sign(k.priv, selfupdate.SigningInputBytes(ver, sha)))
}

// signedUpgrade builds an UpgradeRequest whose signature verifies with
// the test key.
func signedUpgrade(k testUpgradeKeys, ver, url, sha string) apitypes.UpgradeRequest {
	return apitypes.UpgradeRequest{
		Version:   ver,
		URL:       url,
		SHA256:    sha,
		Signature: k.sign(ver, sha),
	}
}

func newUpgrader(t *testing.T) (*Upgrader, *ops.Service, *stubDrainer, *sys.FakeRunner, testUpgradeKeys) {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st := testutil.TempStoreClock(t, clk)
	opsSvc := &ops.Service{Store: st, Clock: clk, Rand: testutil.SeededRand(3)}
	dr := &stubDrainer{}
	fr := sys.NewFakeRunner()
	k := newTestUpgradeKeys(t)
	u := &Upgrader{
		Ops:              opsSvc,
		Reconciler:       dr,
		Run:              fr,
		BinDir:           t.TempDir(),
		StagingDir:       t.TempDir(),
		DrainTimeout:     2 * time.Second,
		RestartAfterSwap: true,
		ExtraKeys:        [][]byte{[]byte(k.pub)},
	}
	return u, opsSvc, dr, fr, k
}

func TestUpgrade_InvalidURLIsCoded400(t *testing.T) {
	u, _, _, _, k := newUpgrader(t)
	for _, url := range []string{"http://github.com/x.tar.gz", "https://evil.example/x.tar.gz"} {
		_, err := u.Upgrade(context.Background(), signedUpgrade(k, "0.2.0", url, strings.Repeat("a", 64)))
		if err == nil {
			t.Fatalf("expected error for url %q", url)
		}
		if ae := apierr.From(err); ae.Code != string(apierr.InvalidRequest) {
			t.Fatalf("url %q: code=%q, want invalid_request", url, ae.Code)
		}
	}
}

func TestUpgrade_BadSignatureIs400NoOperation(t *testing.T) {
	u, opsSvc, _, _, k := newUpgrader(t)
	// A request whose signature does not verify with any approved key is
	// a synchronous 400 (parameter signature) and starts no operation.
	_, err := u.Upgrade(context.Background(), apitypes.UpgradeRequest{
		Version: "0.2.0",
		URL:     "https://github.com/x/y.tar.gz",
		SHA256:  strings.Repeat("a", 64),
		// Signature valid for the WRONG version.
		Signature: k.sign("9.9.9", strings.Repeat("a", 64)),
	})
	if err == nil {
		t.Fatal("expected 400 for a bad release signature")
	}
	if ae := apierr.From(err); ae.Code != string(apierr.InvalidRequest) {
		t.Fatalf("code=%q, want invalid_request (%v)", ae.Code, err)
	}
	if got := apierr.From(err).Details["parameter"]; got != "signature" {
		t.Fatalf("details.parameter=%q, want signature", got)
	}
	// No operation may have been started.
	unfinished, err := opsSvc.ListUnfinished(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(unfinished) != 0 {
		t.Fatalf("a bad-signature upgrade started %d operation(s)", len(unfinished))
	}
}

func TestUpgrade_StartsAgentUpgradeOpAndRejectsOverlap(t *testing.T) {
	u, opsSvc, _, _, k := newUpgrader(t)
	// version.Version is "dev" in tests, so the direction check passes
	// and the op starts; the download then fails (host unreachable), but
	// the operation creation and the concurrent-op guard are what we
	// assert.
	req := signedUpgrade(k, "0.2.0", "https://github.com/x/y.tar.gz", strings.Repeat("a", 64))
	op, err := u.Upgrade(context.Background(), req)
	if err != nil {
		t.Fatalf("Upgrade: %v", err)
	}
	if op.Kind != apitypes.OpAgentUpgrade {
		t.Fatalf("kind=%q, want agent.upgrade", op.Kind)
	}
	if op.DeploymentID != "" {
		t.Fatalf("agent-level op must have no deployment_id, got %q", op.DeploymentID)
	}

	// A concurrent upgrade while the first is still running → 409.
	if _, err := u.Upgrade(context.Background(), req); err != nil {
		if ae := apierr.From(err); ae.Code != string(apierr.OperationInProgress) {
			t.Fatalf("concurrent upgrade: code=%q, want operation_in_progress (%v)", ae.Code, err)
		}
	} else {
		t.Fatal("expected 409 for concurrent upgrade")
	}
	_ = opsSvc
}

func TestUpgrade_JournalWrittenAtStartAndClearedOnFailure(t *testing.T) {
	u, _, _, _, k := newUpgrader(t)
	jp := u.journalPath()
	op, err := u.Upgrade(context.Background(), signedUpgrade(k, "0.2.0", "https://github.com/x/y.tar.gz", strings.Repeat("a", 64)))
	if err != nil {
		t.Fatalf("Upgrade: %v", err)
	}
	jn, err := readUpgradeJournal(jp)
	if err != nil {
		t.Fatalf("journal missing after op start: %v", err)
	}
	if jn.OpID != op.ID || jn.To != "0.2.0" {
		t.Fatalf("journal=%+v, want op %s → 0.2.0", jn, op.ID)
	}
	if jn.From != "dev" {
		t.Fatalf("journal.from=%q, want dev (test build)", jn.From)
	}
	// The download fails (github.com unreachable in unit tests); the
	// journal is cleaned once the operation ends.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		unfinished, err := u.Ops.ListUnfinished(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(unfinished) == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	unfinished, _ := u.Ops.ListUnfinished(context.Background())
	if len(unfinished) > 0 {
		t.Fatalf("upgrade op still running: %d", len(unfinished))
	}
	if _, err := readUpgradeJournal(jp); err == nil {
		t.Fatal("journal not cleaned after the operation finished")
	}
}

// serveRelease serves a one-file release tarball and prepares u to accept
// it: installed old binary, passing self-test, allowed host.
func serveRelease(t *testing.T, u *Upgrader, fr *sys.FakeRunner, k testUpgradeKeys) apitypes.UpgradeRequest {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "scagent", Mode: 0o755, Size: 3}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write([]byte("new"))
	_ = tw.Close()
	_ = gz.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(buf.Bytes())
	}))
	t.Cleanup(srv.Close)
	u.AllowedHosts, u.AllowInsecureEndpoint = []string{"127.0.0.1"}, true
	u.JournalPath = filepath.Join(t.TempDir(), "upgrade-journal.json")
	if err := os.WriteFile(filepath.Join(u.BinDir, "scagent"), []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(u.StagingDir, "scagent.new")
	fr.On(staged, "version").Return(sys.Result{}, nil)
	fr.On(staged, "config", "check").Return(sys.Result{}, nil)
	sum := sha256.Sum256(buf.Bytes())
	return signedUpgrade(k, "0.2.0", srv.URL, hex.EncodeToString(sum[:]))
}

// A successful upgrade must not wait for its own operation in the drain,
// must record the swap before restarting, and must leave the verdict to
// the process that starts next.
func TestUpgrade_SwapsRestartsAndLeavesVerdictToSuccessor(t *testing.T) {
	u, opsSvc, _, fr, k := newUpgrader(t)
	req := serveRelease(t, u, fr, k)
	atRestart := make(chan upgradeJournal, 1)
	u.Restart = func(context.Context) error {
		jn, _ := readUpgradeJournal(u.JournalPath)
		atRestart <- jn
		return nil
	}
	// An unrelated operation does not count as a running upgrade (it is
	// waited for in the drain instead).
	other, err := opsSvc.Start(context.Background(), "app-1", apitypes.OpDeploymentDelete)
	if err != nil {
		t.Fatal(err)
	}
	op, err := u.Upgrade(context.Background(), req)
	if err != nil {
		t.Fatalf("Upgrade with an unrelated operation in flight: %v", err)
	}
	if err := opsSvc.Succeed(context.Background(), other.ID, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case jn := <-atRestart:
		if jn.OpID != op.ID || !jn.Swapped {
			t.Fatalf("journal at restart = %+v, want op %s swapped", jn, op.ID)
		}
	case <-time.After(10 * time.Second):
		got, _ := opsSvc.Get(context.Background(), op.ID)
		t.Fatalf("restart never requested; op = %+v", got)
	}
	if b, _ := os.ReadFile(filepath.Join(u.BinDir, "scagent")); string(b) != "new" {
		t.Fatalf("bin = %q, want new", b)
	}
	time.Sleep(50 * time.Millisecond)
	if got, _ := opsSvc.Get(context.Background(), op.ID); got.State == apitypes.OpSucceeded || got.State == apitypes.OpFailed {
		t.Fatalf("op already %q before the new process confirmed it", got.State)
	}
	if err := recoverUpgrade(context.Background(), opsSvc, nil, u.JournalPath, "0.2.0", nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := opsSvc.Get(context.Background(), op.ID); got.State != apitypes.OpSucceeded {
		t.Fatalf("op after recovery = %q, want succeeded", got.State)
	}
}

// The restart must not block: systemctl would be killed with the agent.
func TestUpgradeRunner_RestartIsQueuedAndChecksExitCode(t *testing.T) {
	u, _, _, fr, _ := newUpgrader(t)
	fr.On("systemctl", "--no-block", "restart", "scagent").Return(sys.Result{ExitCode: 1, Stderr: []byte("refused")}, nil)
	if err := (upgradeRunner{u: u}).Restart(context.Background()); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("err = %v, want the systemctl failure", err)
	}
	// Killed by the very restart it requested: not a failure.
	u, _, _, fr, _ = newUpgrader(t)
	fr.On("systemctl", "--no-block", "restart", "scagent").Return(sys.Result{ExitCode: -1}, nil)
	if err := (upgradeRunner{u: u}).Restart(context.Background()); err != nil {
		t.Fatalf("systemctl killed by the restart: %v", err)
	}
}
