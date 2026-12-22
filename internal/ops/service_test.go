// SPDX-License-Identifier: Apache-2.0

package ops

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// newOpsTest opens a store on a fake clock and returns a Service sharing
// that clock, so operation timestamps and the store's updated_at agree.
func newOpsTest(t *testing.T) (*Service, *sys.FakeClock) {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 20, 15, 4, 5, 0, time.UTC))
	st, err := state.Open(context.Background(), filepath.Join(t.TempDir(), "state.db"), clk)
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return &Service{Store: st, Clock: clk, Rand: testutil.SeededRand(1)}, clk
}

func TestOperation_JSONMatchesGuideExample(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 20, 15, 4, 5, 0, time.UTC))
	st, err := state.Open(context.Background(), filepath.Join(t.TempDir(), "state.db"), clk)
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	// The guide example's id, injected so the golden matches it exactly.
	idBytes, err := hex.DecodeString("9f2c41d07a3b5e8c1d2f3a4b")
	if err != nil {
		t.Fatalf("DecodeString: %v", err)
	}
	svc := &Service{Store: st, Clock: clk, Rand: bytes.NewReader(idBytes)}
	ctx := context.Background()
	op, err := svc.Start(ctx, "app-7f3a9c", apitypes.OpDeploymentCreate,
		"validate", "admit", "resolve_images", "containers")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	steps := []struct {
		name, st, detail string
		advance          time.Duration
	}{
		{"validate", apitypes.OpRunning, "", 0},
		{"validate", apitypes.OpSucceeded, "", time.Second},
		{"admit", apitypes.OpRunning, "", time.Second},
		{"admit", apitypes.OpSucceeded, "", time.Second},
		{"resolve_images", apitypes.OpRunning, "pulling ghcr.io/acme/web:1.4", time.Second},
		{"containers", apitypes.OpPending, "", 3 * time.Second},
	}
	for _, s := range steps {
		clk.Advance(s.advance)
		if err := svc.Step(ctx, op.ID, s.name, s.st, s.detail); err != nil {
			t.Fatalf("Step(%s, %s): %v", s.name, s.st, err)
		}
	}
	got, err := svc.Get(ctx, op.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	b, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	b = append(b, '\n')
	// The golden mirrors the guide §9.3 example: explicit "result":null
	// and "error":null, detail/started_at/finished_at omitted where
	// unset. The service sets started_at on first running and
	// finished_at on succeeded|failed, so admit and resolve_images carry
	// the timestamps the example leaves out.
	testutil.Golden(t, "operation_guide_example", b)
}

func TestOps_IDFormat(t *testing.T) {
	svc, _ := newOpsTest(t)
	op, err := svc.Start(context.Background(), "", apitypes.OpAgentUpgrade, "download")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !apitypes.IsOperationID(op.ID) {
		t.Fatalf("id %q does not match ^op_[0-9a-f]{24}$", op.ID)
	}
}

func TestOps_KindsAreConstants(t *testing.T) {
	svc, _ := newOpsTest(t)
	if _, err := svc.Start(context.Background(), "", "bogus.kind", "x"); err == nil {
		t.Fatalf("Start with unknown kind must fail")
	}
}

func TestOps_StepsPreRegisteredPending(t *testing.T) {
	svc, _ := newOpsTest(t)
	op, err := svc.Start(context.Background(), "app-1", apitypes.OpDeploymentCreate, "a", "b", "c")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	got, err := svc.Get(context.Background(), op.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(got.Steps) != 3 {
		t.Fatalf("steps: got %d, want 3", len(got.Steps))
	}
	for i, s := range got.Steps {
		if s.State != apitypes.OpPending {
			t.Fatalf("step %d state: got %q, want pending", i, s.State)
		}
	}
}

func TestOps_StepTimestamps(t *testing.T) {
	svc, _ := newOpsTest(t)
	op, err := svc.Start(context.Background(), "app-1", apitypes.OpDeploymentCreate, "a", "b")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	ctx := context.Background()
	if err := svc.Step(ctx, op.ID, "a", apitypes.OpRunning, ""); err != nil {
		t.Fatalf("Step a running: %v", err)
	}
	got, _ := svc.Get(ctx, op.ID)
	if got.Steps[0].StartedAt == nil {
		t.Fatalf("a.started_at not set on first running")
	}
	if got.Steps[0].FinishedAt != nil {
		t.Fatalf("a.finished_at set while running")
	}
	if err := svc.Step(ctx, op.ID, "a", apitypes.OpSucceeded, ""); err != nil {
		t.Fatalf("Step a succeeded: %v", err)
	}
	got, _ = svc.Get(ctx, op.ID)
	if got.Steps[0].FinishedAt == nil {
		t.Fatalf("a.finished_at not set on succeeded")
	}
	if err := svc.Step(ctx, op.ID, "b", apitypes.OpSucceeded, ""); err != nil {
		t.Fatalf("Step b succeeded: %v", err)
	}
	got, _ = svc.Get(ctx, op.ID)
	if got.Steps[1].StartedAt != nil {
		t.Fatalf("b.started_at set for a step that never ran")
	}
	if got.Steps[1].FinishedAt == nil {
		t.Fatalf("b.finished_at not set")
	}
}

func TestOps_SucceedStoresKindSpecificResult(t *testing.T) {
	svc, _ := newOpsTest(t)
	op, err := svc.Start(context.Background(), "app-1", apitypes.OpDeploymentCreate, "admit")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	ctx := context.Background()
	result := map[string]any{"id": "app-1", "state": "running"}
	if err := svc.Succeed(ctx, op.ID, result); err != nil {
		t.Fatalf("Succeed: %v", err)
	}
	got, err := svc.Get(ctx, op.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != apitypes.OpSucceeded {
		t.Fatalf("state: got %q, want succeeded", got.State)
	}
	var stored map[string]any
	if err := json.Unmarshal(got.Result, &stored); err != nil {
		t.Fatalf("result is not valid JSON: %v", err)
	}
	if stored["id"] != "app-1" {
		t.Fatalf("result id: got %v, want app-1", stored["id"])
	}
	if got.Error != nil {
		t.Fatalf("error: got %+v, want nil", got.Error)
	}
}

func TestOps_ResultOutputCapped64KiB(t *testing.T) {
	svc, _ := newOpsTest(t)
	op, err := svc.Start(context.Background(), "app-1", apitypes.OpDeploymentCreate, "admit")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	ctx := context.Background()
	big := map[string]any{"blob": strings.Repeat("x", 1<<20)}
	if err := svc.Succeed(ctx, op.ID, big); err != nil {
		t.Fatalf("Succeed: %v", err)
	}
	got, _ := svc.Get(ctx, op.ID)
	if len(got.Result) > resultCap {
		t.Fatalf("result: got %d bytes, want <= %d", len(got.Result), resultCap)
	}
}

func TestOps_InFlightReturnsRunningOpAndFalseAfterFinish(t *testing.T) {
	svc, _ := newOpsTest(t)
	ctx := context.Background()
	op, err := svc.Start(ctx, "app-1", apitypes.OpDeploymentCreate, "admit")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	id, ok, err := svc.InFlight(ctx, "app-1")
	if err != nil || !ok || id != op.ID {
		t.Fatalf("InFlight: got (%q, %v, %v), want (%q, true, nil)", id, ok, err, op.ID)
	}
	if err := svc.Succeed(ctx, op.ID, map[string]any{"id": "app-1"}); err != nil {
		t.Fatalf("Succeed: %v", err)
	}
	if _, ok, err := svc.InFlight(ctx, "app-1"); err != nil || ok {
		t.Fatalf("InFlight after finish: got ok=%v err=%v, want false, nil", ok, err)
	}
}

func TestOps_RetainedAtLeast24h(t *testing.T) {
	svc, clk := newOpsTest(t)
	ctx := context.Background()
	op, err := svc.Start(ctx, "app-1", apitypes.OpDeploymentCreate, "admit")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := svc.Succeed(ctx, op.ID, map[string]any{"id": "app-1"}); err != nil {
		t.Fatalf("Succeed: %v", err)
	}
	// A 24 h advance with a 24 h retention keeps the finished op.
	clk.Advance(24 * time.Hour)
	if n, err := svc.Prune(ctx, 24*time.Hour); err != nil || n != 0 {
		t.Fatalf("Prune at 24h: got (%d, %v), want (0, nil)", n, err)
	}
	// After the retention it is removed.
	clk.Advance(24 * time.Hour)
	if n, err := svc.Prune(ctx, 24*time.Hour); err != nil || n != 1 {
		t.Fatalf("Prune after retention: got (%d, %v), want (1, nil)", n, err)
	}
	// Unfinished operations are never pruned.
	op2, err := svc.Start(ctx, "app-2", apitypes.OpDeploymentCreate, "admit")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	clk.Advance(48 * time.Hour)
	if n, err := svc.Prune(ctx, 24*time.Hour); err != nil || n != 0 {
		t.Fatalf("Prune with running op: got (%d, %v), want (0, nil)", n, err)
	}
	if _, err := svc.Get(ctx, op2.ID); err != nil {
		t.Fatalf("running op pruned: %v", err)
	}
}

func TestOps_ErrorUsesCanonicalCodesOnly(t *testing.T) {
	svc, _ := newOpsTest(t)
	op, err := svc.Start(context.Background(), "app-1", apitypes.OpDeploymentCreate, "admit")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	ctx := context.Background()
	ae := apierr.NewCode(apierr.ImagePullFailed, "pull failed").WithDetails("image", "ghcr.io/acme/web:1.4")
	if err := svc.Fail(ctx, op.ID, ae); err != nil {
		t.Fatalf("Fail: %v", err)
	}
	got, _ := svc.Get(ctx, op.ID)
	if got.State != apitypes.OpFailed {
		t.Fatalf("state: got %q, want failed", got.State)
	}
	if got.Error == nil {
		t.Fatalf("error: got nil, want detail")
	}
	if got.Error.Code != "image_pull_failed" || got.Error.Message != "pull failed" {
		t.Fatalf("error: got %+v", got.Error)
	}
	if got.Error.Details["image"] != "ghcr.io/acme/web:1.4" {
		t.Fatalf("error details: got %+v", got.Error.Details)
	}
}

func TestOps_FailStoresCodeNotCause(t *testing.T) {
	svc, _ := newOpsTest(t)
	op, err := svc.Start(context.Background(), "app-1", apitypes.OpDeploymentCreate, "admit")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	ctx := context.Background()
	if err := svc.Fail(ctx, op.ID, errors.New("secret root cause")); err != nil {
		t.Fatalf("Fail: %v", err)
	}
	got, _ := svc.Get(ctx, op.ID)
	if got.Error == nil {
		t.Fatalf("error: got nil")
	}
	if got.Error.Code != apierr.Internal || got.Error.Message != "internal error" {
		t.Fatalf("error: got %+v, want internal/internal error", got.Error)
	}
	if strings.Contains(got.Error.Message, "secret") {
		t.Fatalf("raw cause leaked: %s", got.Error.Message)
	}
}

func TestOps_LifecycleStates(t *testing.T) {
	svc, _ := newOpsTest(t)
	ctx := context.Background()
	op, err := svc.Start(ctx, "app-1", apitypes.OpDeploymentCreate, "admit")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	got, _ := svc.Get(ctx, op.ID)
	if got.State != apitypes.OpPending {
		t.Fatalf("state: got %q, want pending", got.State)
	}
	if err := svc.Step(ctx, op.ID, "admit", apitypes.OpRunning, ""); err != nil {
		t.Fatalf("Step: %v", err)
	}
	got, _ = svc.Get(ctx, op.ID)
	if got.State != apitypes.OpRunning {
		t.Fatalf("state: got %q, want running", got.State)
	}
	if err := svc.Succeed(ctx, op.ID, map[string]any{"id": "app-1"}); err != nil {
		t.Fatalf("Succeed: %v", err)
	}
	got, _ = svc.Get(ctx, op.ID)
	if got.State != apitypes.OpSucceeded {
		t.Fatalf("state: got %q, want succeeded", got.State)
	}
}

func TestOps_Wait_ReturnsWhenDone(t *testing.T) {
	svc, clk := newOpsTest(t)
	ctx := context.Background()
	op, err := svc.Start(ctx, "app-1", apitypes.OpDeploymentCreate, "admit")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	type result struct {
		op   apitypes.Operation
		done bool
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		op, done, err := svc.Wait(ctx, op.ID, 10*time.Second)
		ch <- result{op, done, err}
	}()
	clk.BlockUntil(1) // the Wait ticker is registered
	for i := 0; i < 3; i++ {
		clk.Advance(100 * time.Millisecond)
	}
	if err := svc.Succeed(ctx, op.ID, map[string]any{"id": "app-1"}); err != nil {
		t.Fatalf("Succeed: %v", err)
	}
	clk.Advance(100 * time.Millisecond)
	select {
	case r := <-ch:
		if r.err != nil || !r.done {
			t.Fatalf("Wait: got (done=%v, err=%v), want (true, nil)", r.done, r.err)
		}
		if r.op.State != apitypes.OpSucceeded {
			t.Fatalf("Wait op state: got %q, want succeeded", r.op.State)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("Wait did not return after completion")
	}
}

func TestOps_Wait_TimesOut(t *testing.T) {
	svc, clk := newOpsTest(t)
	ctx := context.Background()
	op, err := svc.Start(ctx, "app-1", apitypes.OpDeploymentCreate, "admit")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	ch := make(chan bool, 1)
	go func() {
		_, done, err := svc.Wait(ctx, op.ID, 300*time.Millisecond)
		if err != nil {
			t.Errorf("Wait: %v", err)
		}
		ch <- done
	}()
	clk.BlockUntil(1)
	for i := 0; i < 3; i++ {
		clk.Advance(100 * time.Millisecond)
	}
	select {
	case done := <-ch:
		if done {
			t.Fatalf("Wait: got done=true, want false on timeout")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("Wait did not time out")
	}
}

func TestOps_WaitCapped120s(t *testing.T) {
	svc, clk := newOpsTest(t)
	ctx := context.Background()
	op, err := svc.Start(ctx, "app-1", apitypes.OpDeploymentCreate, "admit")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	ch := make(chan bool, 1)
	go func() {
		_, done, err := svc.Wait(ctx, op.ID, 10*time.Hour)
		if err != nil {
			t.Errorf("Wait: %v", err)
		}
		ch <- done
	}()
	clk.BlockUntil(1)
	clk.Advance(MaxWait + time.Second)
	select {
	case done := <-ch:
		if done {
			t.Fatalf("Wait: got done=true, want false after the 120 s cap")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("Wait did not respect the 120 s cap")
	}
}

// A shutdown cancels the context the work ran on; the outcome must still
// be recorded, or the operation stays running forever.
func TestOps_TerminalStateRecordedWithCancelledContext(t *testing.T) {
	svc, _ := newOpsTest(t)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for name, finish := range map[string]func(id string) error{
		apitypes.OpSucceeded: func(id string) error { return svc.Succeed(cancelled, id, nil) },
		apitypes.OpFailed:    func(id string) error { return svc.Fail(cancelled, id, context.Canceled) },
		apitypes.OpFailed + " with result": func(id string) error {
			return svc.FailWithResult(cancelled, id, context.Canceled, map[string]any{"rolled_back": true})
		},
	} {
		op, err := svc.Start(context.Background(), "app-1", apitypes.OpDeploymentDelete)
		if err != nil {
			t.Fatal(err)
		}
		if err := finish(op.ID); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := svc.Get(context.Background(), op.ID)
		if err != nil || !strings.HasPrefix(name, got.State) {
			t.Fatalf("%s: state=%q err=%v", name, got.State, err)
		}
	}
}

func TestOps_FailInterruptedClosesOnlyUnfinished(t *testing.T) {
	svc, _ := newOpsTest(t)
	ctx := context.Background()
	start := func(kind string) string {
		op, err := svc.Start(ctx, "app-1", kind, "one")
		if err != nil {
			t.Fatal(err)
		}
		return op.ID
	}
	done := start(apitypes.OpDeploymentCreate)
	if err := svc.Succeed(ctx, done, nil); err != nil {
		t.Fatal(err)
	}
	pending := start(apitypes.OpBackupCreate)
	running := start(apitypes.OpDeploymentDelete)
	if err := svc.Step(ctx, running, "one", apitypes.OpRunning, ""); err != nil {
		t.Fatal(err)
	}

	closed, err := svc.FailInterrupted(ctx)
	if err != nil || len(closed) != 2 {
		t.Fatalf("closed %v (%v), want the 2 unfinished", closed, err)
	}
	for _, id := range []string{pending, running} {
		op, err := svc.Get(ctx, id)
		if err != nil || op.State != apitypes.OpFailed || op.Error == nil || op.Error.Details["interrupted"] != true {
			t.Fatalf("op %s = %+v (%v), want failed with details.interrupted", id, op, err)
		}
	}
	if op, _ := svc.Get(ctx, done); op.State != apitypes.OpSucceeded {
		t.Fatalf("finished op became %q", op.State)
	}
}
