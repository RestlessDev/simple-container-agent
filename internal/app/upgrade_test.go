// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// stubDrainer records SetPaused calls.
type stubDrainer struct{ paused bool }

func (d *stubDrainer) SetPaused(p bool) { d.paused = p }
func (d *stubDrainer) Paused() bool     { return d.paused }

func newUpgrader(t *testing.T) (*Upgrader, *ops.Service, *stubDrainer, *sys.FakeRunner) {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st := testutil.TempStoreClock(t, clk)
	opsSvc := &ops.Service{Store: st, Clock: clk, Rand: testutil.SeededRand(3)}
	dr := &stubDrainer{}
	fr := sys.NewFakeRunner()
	u := &Upgrader{
		Ops:              opsSvc,
		Reconciler:       dr,
		Run:              fr,
		BinDir:           t.TempDir(),
		StagingDir:       t.TempDir(),
		DrainTimeout:     2 * time.Second,
		RestartAfterSwap: true,
	}
	return u, opsSvc, dr, fr
}

func TestUpgrade_InvalidURLIsCoded400(t *testing.T) {
	u, _, _, _ := newUpgrader(t)
	for _, url := range []string{"http://github.com/x.tar.gz", "https://evil.example/x.tar.gz"} {
		_, err := u.Upgrade(context.Background(), apitypes.UpgradeRequest{
			Version: "0.2.0",
			URL:     url,
			SHA256:  strings.Repeat("a", 64),
		})
		if err == nil {
			t.Fatalf("expected error for url %q", url)
		}
		if ae := apierr.From(err); ae.Code != string(apierr.InvalidRequest) {
			t.Fatalf("url %q: code=%q, want invalid_request", url, ae.Code)
		}
	}
}

func TestUpgrade_StartsAgentUpgradeOpAndRejectsOverlap(t *testing.T) {
	u, opsSvc, _, _ := newUpgrader(t)
	// version.Version is "dev" in tests, so the direction check passes and
	// the op starts; the download then fails (signature/host), but the
	// operation creation and the concurrent-op guard are what we assert.
	req := apitypes.UpgradeRequest{
		Version: "0.2.0",
		URL:     "https://github.com/x/y.tar.gz",
		SHA256:  strings.Repeat("a", 64),
		// Signature empty → VerifySignature fails on the download path; the
		// op is still started first and then fails. Good enough for wiring.
	}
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
