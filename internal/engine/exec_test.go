// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/capacity"
	"github.com/RestlessDev/simple-container-agent/internal/config"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/atrest"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/ports"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// execAndWait runs Exec and waits for the operation.
func execAndWait(t *testing.T, env *testEnv, depID string, req apitypes.ExecRequest) state.Operation {
	t.Helper()
	op, err := env.e.Exec(context.Background(), depID, req)
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	return waitForOpAdvancing(t, env, op.ID)
}

func TestExec_RunsCommandAndStoresResult(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, depReq("app-1", true))
	env.fake.SetExecResult(containerIDFor(t, env, "app-1", "web"), podman.ExecResult{
		ExitCode: 7, Stdout: []byte("out\n"), Stderr: []byte("err\n"), Truncated: true, TimedOut: false,
	})
	timeout := 30
	maxOut := 65536
	op := execAndWait(t, env, "app-1", apitypes.ExecRequest{
		Service: "web", Cmd: []string{"sh", "-c", "echo hi"},
		TimeoutS: &timeout, MaxOutputBytes: &maxOut,
	})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("state: got %q, want %q (error %s)", op.State, apitypes.OpSucceeded, op.ErrorJSON)
	}
	var res apitypes.ExecResult
	if err := json.Unmarshal(op.ResultJSON, &res); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if res.ExitCode != 7 || res.Stdout != "out\n" || res.Stderr != "err\n" || !res.Truncated || res.TimedOut {
		t.Fatalf("result: %+v", res)
	}
	calls := env.fake.ExecCalls()
	if len(calls) != 1 {
		t.Fatalf("Exec calls: got %d, want 1", len(calls))
	}
	if calls[0].ID != containerIDFor(t, env, "app-1", "web") {
		t.Fatalf("exec container: got %q", calls[0].ID)
	}
	if len(calls[0].Argv) != 3 || calls[0].Argv[0] != "sh" || calls[0].Argv[1] != "-c" || calls[0].Argv[2] != "echo hi" {
		t.Fatalf("argv: got %v, want [sh -c \"echo hi\"]", calls[0].Argv)
	}
}

func TestExec_UnknownServiceIs404(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, depReq("app-1", true))
	_, err := env.e.Exec(context.Background(), "app-1", apitypes.ExecRequest{Service: "nope", Cmd: []string{"true"}})
	if err == nil || !strings.Contains(err.Error(), "not_found") {
		t.Fatalf("err: got %v, want not_found", err)
	}
}

// A shutdown ends the exec early; that must not be reported as success.
func TestExec_CutOffByShutdownFails(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, depReq("app-1", true))
	cid := containerIDFor(t, env, "app-1", "web")
	env.fake.BlockExec(cid)
	op, err := env.e.Exec(context.Background(), "app-1", apitypes.ExecRequest{Service: "web", Cmd: []string{"sleep", "60"}})
	if err != nil {
		t.Fatal(err)
	}
	env.e.cancel()
	env.fake.ReleaseExec(cid)
	env.e.wg.Wait()
	got, err := env.e.deps.Ops.Get(context.Background(), op.ID)
	if err != nil || got.State != apitypes.OpFailed || got.Error == nil || got.Error.Details["interrupted"] != true {
		t.Fatalf("op = %+v (%v), want failed with details.interrupted", got, err)
	}
}

func TestExec_OutputNeverLogged(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st := testutil.TempStoreClock(t, clk)
	fake := podman.NewFake(clk)
	sealer := &fakeSealer{values: map[string][]byte{}}
	box := atrest.NewBox([32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32})
	cfg := config.Default()
	rnd := rand.New(rand.NewSource(1))
	opsSvc := &ops.Service{Store: st, Clock: clk, Rand: rnd}
	alloc := ports.New(st, ports.DefaultRange(), cfg.Policy().ReservedPorts, freeProbe{}, rnd)
	ledger := capacity.New(st, capacity.Host{MemoryBytes: 8 << 30, CPUs: 4, DiskBytes: 100 << 30, PortsTotal: 20000},
		capacity.Config{
			ReserveMemoryBytes:   512 << 20,
			ReserveDiskPercent:   10,
			ReserveCPUMillicores: 1000,
			OvercommitCPU:        4.0,
			OvercommitMemory:     1.0,
			OvercommitDisk:       1.0,
			MaxDeployments:       50,
			DefaultMemoryBytes:   512 << 20,
			DiskLowPercent:       10,
			DiskCriticalPercent:  3,
		}, diskProbe{pct: float64Ptr(50)})
	var logBuf bytes.Buffer
	e := New(Deps{
		Store: st, Podman: fake, Ops: opsSvc, Ports: alloc, Cap: ledger,
		Sealer: sealer, AtRest: box, Clock: clk, Rand: rnd, Cfg: cfg,
		Quota: &fakeQuota{}, Firewall: &fakeFirewall{},
		Log: slog.New(slog.NewTextHandler(&logBuf, nil)),
	})
	t.Cleanup(func() { e.Shutdown(context.Background()) })
	env := &testEnv{e: e, fake: fake, sealer: sealer, st: st, clk: clk, quota: &fakeQuota{}, fw: &fakeFirewall{}, alloc: alloc, ledger: ledger, diskPct: float64Ptr(50)}

	createAndWait(t, env, depReq("app-1", true))
	fake.SetExecResult(containerIDFor(t, env, "app-1", "web"), podman.ExecResult{
		ExitCode: 0, Stdout: []byte("SECRET-OUTPUT-42"), Stderr: []byte("SECRET-ERR-42"),
	})
	timeout := 30
	maxOut := 65536
	op := execAndWait(t, env, "app-1", apitypes.ExecRequest{
		Service: "web", Cmd: []string{"cat", "/etc/passwd"},
		TimeoutS: &timeout, MaxOutputBytes: &maxOut,
	})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("state: got %q, want %q", op.State, apitypes.OpSucceeded)
	}
	logged := logBuf.String()
	if strings.Contains(logged, "SECRET-OUTPUT-42") || strings.Contains(logged, "SECRET-ERR-42") {
		t.Fatalf("exec output was logged:\n%s", logged)
	}
}

func float64Ptr(v float64) *float64 { return &v }
