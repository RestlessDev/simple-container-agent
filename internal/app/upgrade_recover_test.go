// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/events"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// recoverHarness builds an ops service, events store and journal path
// mirroring the wired production components.
type recoverHarness struct {
	ops  *ops.Service
	ests *events.Store
	bus  *events.Bus
	jp   string
}

func newRecoverHarness(t *testing.T) *recoverHarness {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st := testutil.TempStoreClock(t, clk)
	opsSvc := &ops.Service{Store: st, Clock: clk, Rand: testutil.SeededRand(3)}
	ests := events.NewStore(st, clk)
	bus := events.NewBus(st, clk)
	return &recoverHarness{
		ops:  opsSvc,
		ests: ests,
		bus:  bus,
		jp:   filepath.Join(t.TempDir(), "upgrade-journal.json"),
	}
}

func (h *recoverHarness) startUpgradeOp(t *testing.T) apitypes.Operation {
	t.Helper()
	op, err := h.ops.Start(context.Background(), "", apitypes.OpAgentUpgrade, "verify", "download", "install")
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func (h *recoverHarness) journal(t *testing.T, opID string, jn upgradeJournal) {
	t.Helper()
	jn.OpID = opID
	if err := writeUpgradeJournal(h.jp, jn); err != nil {
		t.Fatal(err)
	}
}

func (h *recoverHarness) opState(t *testing.T, id string) apitypes.Operation {
	t.Helper()
	op, err := h.ops.Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func TestRecoverUpgrade_NewProcessSucceedsAndEmitsAgentUpgraded(t *testing.T) {
	h := newRecoverHarness(t)
	op := h.startUpgradeOp(t)
	h.journal(t, op.ID, upgradeJournal{From: "dev", To: "0.2.0"})

	err := recoverUpgrade(context.Background(), h.ops, h.bus, h.jp, "0.2.0",
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("recoverUpgrade: %v", err)
	}
	got := h.opState(t, op.ID)
	if got.State != apitypes.OpSucceeded {
		t.Fatalf("state=%s, want succeeded", got.State)
	}
	var res map[string]string
	if err := json.Unmarshal(got.Result, &res); err != nil {
		t.Fatalf("result: %v", err)
	}
	if res["from"] != "dev" || res["to"] != "0.2.0" {
		t.Fatalf("result=%v, want from dev → 0.2.0", res)
	}
	// The agent.upgraded event must be persisted for /v1/events.
	evs, err := h.ests.Since(context.Background(), 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range evs {
		if ev.Type == apitypes.EventAgentUpgraded {
			found = true
			var data map[string]string
			if err := json.Unmarshal(ev.Data, &data); err != nil {
				t.Fatalf("event data: %v", err)
			}
			if data["to"] != "0.2.0" {
				t.Fatalf("event payload=%v, want to=0.2.0", data)
			}
		}
	}
	if !found {
		t.Fatal("no agent.upgraded event was emitted")
	}
	if _, err := readUpgradeJournal(h.jp); err == nil {
		t.Fatal("journal not removed after recovery")
	}
}

func TestRecoverUpgrade_RolledBackFailsWithRolledBack(t *testing.T) {
	h := newRecoverHarness(t)
	op := h.startUpgradeOp(t)
	// The swap completed (swapped=true) but the old binary is running
	// again: the watchdog restored scagent.prev (task 46).
	h.journal(t, op.ID, upgradeJournal{From: "dev", To: "0.2.0", Swapped: true})

	err := recoverUpgrade(context.Background(), h.ops, h.bus, h.jp, "dev",
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("recoverUpgrade: %v", err)
	}
	got := h.opState(t, op.ID)
	if got.State != apitypes.OpFailed {
		t.Fatalf("state=%s, want failed", got.State)
	}
	var res map[string]any
	if err := json.Unmarshal(got.Result, &res); err != nil {
		t.Fatalf("result: %v", err)
	}
	if r, _ := res["rolled_back"].(bool); !r {
		t.Fatalf("result=%v, want rolled_back:true", res)
	}
	if _, err := readUpgradeJournal(h.jp); err == nil {
		t.Fatal("journal not removed after recovery")
	}
}

func TestRecoverUpgrade_InterruptedBeforeSwapFailsPlain(t *testing.T) {
	h := newRecoverHarness(t)
	op := h.startUpgradeOp(t)
	// Never swapped: the old process died before the binary swap.
	h.journal(t, op.ID, upgradeJournal{From: "dev", To: "0.2.0"})

	err := recoverUpgrade(context.Background(), h.ops, h.bus, h.jp, "dev",
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("recoverUpgrade: %v", err)
	}
	got := h.opState(t, op.ID)
	if got.State != apitypes.OpFailed {
		t.Fatalf("state=%s, want failed", got.State)
	}
	var res map[string]any
	if err := json.Unmarshal(got.Result, &res); err != nil {
		t.Fatalf("result: %v", err)
	}
	if _, has := res["rolled_back"]; has {
		t.Fatalf("result=%v, want no rolled_back for an interrupted upgrade", res)
	}
}

func TestRecoverUpgrade_NoUnfinishedOpCleansStaleJournal(t *testing.T) {
	h := newRecoverHarness(t)
	// Journal for an operation that is already finished.
	if err := writeUpgradeJournal(h.jp, upgradeJournal{OpID: "op_gone", From: "dev", To: "0.2.0"}); err != nil {
		t.Fatal(err)
	}
	err := recoverUpgrade(context.Background(), h.ops, h.bus, h.jp, "dev",
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("recoverUpgrade: %v", err)
	}
	if _, err := readUpgradeJournal(h.jp); err == nil {
		t.Fatal("stale journal not removed")
	}
}

func TestRecoverUpgrade_MissingJournalIsNoOp(t *testing.T) {
	h := newRecoverHarness(t)
	err := recoverUpgrade(context.Background(), h.ops, h.bus, h.jp, "dev",
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("recoverUpgrade with no journal: %v", err)
	}
}

// The watchdog may only roll back between the swap and the verdict.
func TestUpgradeAwaitingVerdict(t *testing.T) {
	dir := t.TempDir()
	if UpgradeAwaitingVerdict(dir) {
		t.Fatal("no journal: want false")
	}
	p := UpgradeJournalPath(dir)
	if err := writeUpgradeJournal(p, upgradeJournal{OpID: "op_1", To: "0.2.0"}); err != nil {
		t.Fatal(err)
	}
	if UpgradeAwaitingVerdict(dir) {
		t.Fatal("not swapped yet: want false")
	}
	if err := setJournalSwapped(p, "op_1"); err != nil {
		t.Fatal(err)
	}
	if !UpgradeAwaitingVerdict(dir) {
		t.Fatal("swapped, unconfirmed: want true")
	}
}
