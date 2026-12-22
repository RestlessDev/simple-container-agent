// SPDX-License-Identifier: Apache-2.0

package reconcile

import (
	"context"
	"errors"
	"math/rand"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/capacity"
	"github.com/RestlessDev/simple-container-agent/internal/config"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/atrest"
	"github.com/RestlessDev/simple-container-agent/internal/engine"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/ports"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// fakeQuota is a quota.Manager that records calls.
type fakeQuota struct {
	mu    sync.Mutex
	calls []string
}

func (f *fakeQuota) Supported(context.Context) (bool, string) { return true, "" }
func (f *fakeQuota) Apply(context.Context, string, []string, int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "apply")
	return nil
}
func (f *fakeQuota) EnsureLayerQuota(context.Context, string, string, int64) error { return nil }
func (f *fakeQuota) EnsureVolumeQuota(context.Context, string, string, string, int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "ensure-volume")
	return nil
}
func (f *fakeQuota) Usage(context.Context, string) (int64, error) { return 0, nil }
func (f *fakeQuota) Remove(context.Context, string) error         { return nil }
func (f *fakeQuota) Release(context.Context, string) error        { return nil }

// fakeFirewall is a FirewallSync that records calls and can block.
type fakeFirewall struct {
	mu      sync.Mutex
	calls   int
	block   chan struct{}
	entered chan struct{}
}

func (f *fakeFirewall) Apply(context.Context) error {
	if f.entered != nil {
		select {
		case f.entered <- struct{}{}:
		default:
		}
	}
	if f.block != nil {
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return nil
}

func (f *fakeFirewall) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// reset zeroes the call counter (the engine's create pipeline also
// calls Apply via stepFirewall, so tests reset after createAndWait).
func (f *fakeFirewall) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = 0
}

// fakeSealer opens sealed values from a scripted map.
type fakeSealer struct {
	values map[string][]byte
}

func (f *fakeSealer) Open(sv apitypes.SealedValue, aad []byte) ([]byte, error) {
	v, ok := f.values[string(aad)]
	if !ok {
		return nil, errors.New("decrypt failed")
	}
	return append([]byte(nil), v...), nil
}

// testEnv bundles the engine, reconciler and fakes for one test.
type testEnv struct {
	e     *engine.Engine
	r     *Reconciler
	fake  *podman.Fake
	st    *state.Store
	clk   *sys.FakeClock
	quota *fakeQuota
	fw    *fakeFirewall
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st := testutil.TempStoreClock(t, clk)
	fake := podman.NewFake(clk)
	sealer := &fakeSealer{values: map[string][]byte{}}
	box := atrest.NewBox([32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32})
	cfg := config.Default()
	cfg.Reconcile.Interval = config.Duration(24 * time.Hour) // no ticker during tests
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
		}, diskProbe{})
	quotaFake := &fakeQuota{}
	fw := &fakeFirewall{}
	e := engine.New(engine.Deps{
		Store: st, Podman: fake, Ops: opsSvc, Ports: alloc, Cap: ledger,
		Sealer: sealer, AtRest: box, Clock: clk, Rand: rnd, Cfg: cfg,
		Quota: quotaFake, Firewall: fw,
	})
	r := New(Deps{
		Store: st, Podman: fake, Engine: e, Quota: quotaFake, Firewall: fw,
		Clock: clk, Cfg: cfg,
	})
	t.Cleanup(func() { e.Shutdown(context.Background()) })
	return &testEnv{e: e, r: r, fake: fake, st: st, clk: clk, quota: quotaFake, fw: fw}
}

// freeProbe reports every port free.
type freeProbe struct{}

func (freeProbe) Free(proto string, port int) bool { return true }

// diskProbe returns a fixed free-disk percentage.
type diskProbe struct{}

func (diskProbe) FreePercent(context.Context) (float64, error) { return 50, nil }

// happyReq is a minimal two-service deployment.
func happyReq() apitypes.DeploymentRequest {
	memWeb := int64(1 << 30)
	cpuWeb := int64(1000)
	memDB := int64(1 << 30)
	cpuDB := int64(500)
	budget := int64(2 << 30)
	cpuBudget := int64(1500)
	diskBudget := int64(10 << 30)
	groups := []string{"default"}
	start := true
	return apitypes.DeploymentRequest{
		DeploymentID: "app-1",
		Start:        &start,
		Compose: `services:
  web:
    image: ghcr.io/acme/web:1.4
    restart: always
    ports:
      - "8080"
  db:
    image: docker.io/library/postgres:16
    volumes:
      - pgdata:/var/lib/postgresql/data
volumes:
  pgdata: {}
`,
		Resources: &apitypes.Resources{MemoryBytes: &budget, CPUMillicores: &cpuBudget, DiskQuotaBytes: &diskBudget},
		Services: map[string]apitypes.ServiceOverlay{
			"web": {
				Resources: &apitypes.ServiceResources{MemoryBytes: &memWeb, CPUMillicores: &cpuWeb},
				Ports: []apitypes.PortSpec{
					{ContainerPort: 8080, Protocol: "tcp", Kind: "http", Hostnames: []string{"blog.customer.com"}, Groups: &groups},
				},
			},
			"db": {Resources: &apitypes.ServiceResources{MemoryBytes: &memDB, CPUMillicores: &cpuDB}},
		},
		Hostnames: []string{"blog.customer.com"},
		Env:       map[string]string{"APP_ENV": "prod"},
		Labels:    map[string]string{"tenant": "acme"},
	}
}

// createAndWait creates a deployment and waits for the operation.
func createAndWait(t *testing.T, env *testEnv, req apitypes.DeploymentRequest) {
	t.Helper()
	op, err := env.e.Create(context.Background(), req)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	waitForOp(t, env, op.ID)
}

func waitForOp(t *testing.T, env *testEnv, opID string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		op, err := env.st.GetOperation(context.Background(), opID)
		if err != nil {
			t.Fatalf("GetOperation: %v", err)
		}
		if op.State == apitypes.OpSucceeded || op.State == apitypes.OpFailed {
			if op.State == apitypes.OpFailed {
				t.Fatalf("operation %s failed: %s", opID, string(op.ErrorJSON))
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("operation %s did not finish (state %s)", opID, op.State)
		}
		env.clk.Advance(time.Second)
		time.Sleep(5 * time.Millisecond)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met within timeout")
}

func TestPass_RepairsKilledContainer(t *testing.T) {
	env := newTestEnv(t)
	createAndWait(t, env, happyReq())

	// Kill the web container: the reconciler must restart it.
	cs, err := env.fake.ListContainers(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var webID string
	for _, c := range cs {
		if c.Labels["scagent.service"] == "web" {
			webID = c.ID
		}
	}
	if webID == "" {
		t.Fatal("web container not found")
	}
	env.fake.SetContainerState(webID, "exited", 1)

	if _, err := env.r.Pass(context.Background()); err != nil {
		t.Fatalf("Pass: %v", err)
	}
	env.e.Wait()
	waitFor(t, func() bool {
		cs, _ := env.fake.ListContainers(context.Background(), nil)
		for _, c := range cs {
			if c.ID == webID && c.State == "running" {
				return true
			}
		}
		env.clk.Advance(time.Second) // the start pipeline waits a grace period
		return false
	})
}

func TestPass_RemovesOrphanAfterTwoPasses(t *testing.T) {
	env := newTestEnv(t)
	// A managed container whose deployment does not exist.
	if _, err := env.fake.PullImage(context.Background(), "ghcr.io/acme/web:1.4", nil); err != nil {
		t.Fatal(err)
	}
	_, err := env.fake.CreateContainer(context.Background(), podman.ContainerSpec{
		Name:   "scagent-gone-1-web",
		Image:  "ghcr.io/acme/web:1.4",
		Labels: map[string]string{"scagent.managed": "true", "scagent.deployment": "gone-1", "scagent.service": "web"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// First pass: recorded, not removed.
	if _, err := env.r.Pass(context.Background()); err != nil {
		t.Fatalf("Pass 1: %v", err)
	}
	cs, _ := env.fake.ListContainers(context.Background(), nil)
	if len(cs) != 1 {
		t.Fatalf("orphan removed on first pass: %d containers", len(cs))
	}
	// Second pass: removed.
	if _, err := env.r.Pass(context.Background()); err != nil {
		t.Fatalf("Pass 2: %v", err)
	}
	cs, _ = env.fake.ListContainers(context.Background(), nil)
	if len(cs) != 0 {
		t.Fatalf("orphan not removed on second pass: %d containers", len(cs))
	}
}

func TestPass_SteadyStateNoMutations(t *testing.T) {
	env := newTestEnv(t)
	createAndWait(t, env, happyReq())
	env.fake.ResetCalls()

	if _, err := env.r.Pass(context.Background()); err != nil {
		t.Fatalf("Pass: %v", err)
	}
	for _, c := range env.fake.Calls() {
		switch c {
		case "CreateContainer", "StartContainer", "StopContainer", "RemoveContainer",
			"CreateNetwork", "RemoveNetwork", "CreateVolume", "RemoveVolume",
			"CreateSecret", "RemoveSecret":
			t.Fatalf("steady-state pass mutated: %s", c)
		}
	}
}

func TestRun_TriggersOnPodmanEvent(t *testing.T) {
	env := newTestEnv(t)
	createAndWait(t, env, happyReq())
	env.fake.ResetCalls()
	env.fw.reset() // the create pipeline called Apply via stepFirewall

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go env.r.Run(ctx)
	// Wait for the startup pass (each pass calls Firewall.Apply).
	waitFor(t, func() bool { return env.fw.count() >= 1 })

	// A die event for a managed container kicks a pass.
	cs, _ := env.fake.ListContainers(context.Background(), nil)
	env.fake.EmitEvent(podman.Event{
		Type:   "container",
		Action: "die",
		ID:     cs[0].ID,
		Name:   cs[0].Name,
		Labels: cs[0].Labels,
		Time:   env.clk.Now(),
	})
	waitFor(t, func() bool { return env.fw.count() >= 2 })
}

func TestKick_Coalesces(t *testing.T) {
	env := newTestEnv(t)
	createAndWait(t, env, happyReq())
	env.fake.ResetCalls()
	env.fw.reset() // the create pipeline called Apply via stepFirewall

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go env.r.Run(ctx)
	// Wait for the startup pass (each pass calls Firewall.Apply).
	waitFor(t, func() bool { return env.fw.count() >= 1 })

	// Hold a pass in flight so every kick lands while one is pending.
	env.fw.block = make(chan struct{})
	env.fw.entered = make(chan struct{}, 1)
	env.r.Kick("app-1")
	waitFor(t, func() bool {
		select {
		case <-env.fw.entered:
			return true // the kick pass is blocked in Apply
		default:
			return false
		}
	})
	for i := 0; i < 100; i++ {
		env.r.Kick("app-1")
	}
	close(env.fw.block)
	// The startup pass plus the single coalesced kick pass.
	waitFor(t, func() bool { return env.fw.count() >= 2 })
	time.Sleep(50 * time.Millisecond)
	if passes := env.fw.count(); passes > 2 {
		t.Fatalf("100 kicks produced %d passes, want <= 2", passes)
	}
}

func TestPass_SkipsLockedDeployment(t *testing.T) {
	env := newTestEnv(t)
	req := happyReq()
	// every_start: the start pipeline runs the hook, so BlockExec holds
	// the deployment lock deterministically while the pass runs.
	req.PostDeploy = []apitypes.PostDeployStep{{Service: "web", Script: "true", OnFailure: "fail_deployment", Run: "every_start"}}
	createAndWait(t, env, req)

	cs, _ := env.fake.ListContainers(context.Background(), nil)
	var webID string
	for _, c := range cs {
		if c.Labels["scagent.service"] == "web" {
			webID = c.ID
		}
	}
	// Force the start pipeline to run (and reach the blocked hook).
	env.fake.SetContainerState(webID, "exited", 1)
	env.fake.BlockExec(webID)
	ctx := context.Background()
	go func() { _, _ = env.e.Start(ctx, "app-1", "web") }()
	waitFor(t, func() bool { return env.e.Locked("app-1") })

	report, err := env.r.Pass(ctx)
	if err != nil {
		t.Fatalf("Pass: %v", err)
	}
	for _, a := range report.Actions {
		if a.Deployment == "app-1" {
			t.Fatalf("action for locked deployment: %+v", a)
		}
	}
	env.fake.ReleaseExec(webID)
	env.e.Wait()
}

func TestPass_StaleCreatingMarkedFailed(t *testing.T) {
	env := newTestEnv(t)
	req := happyReq()
	start := false
	req.Start = &start
	op, err := env.e.Create(context.Background(), req)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	waitForOp(t, env, op.ID)

	// Simulate a crash mid-create: the deployment sits in creating
	// state past the stale window with no live operation.
	err = env.st.UpdateDeployment(context.Background(), "app-1", func(d *state.Deployment) {
		d.State = apitypes.StateCreating
	})
	if err != nil {
		t.Fatal(err)
	}
	env.clk.Advance(staleCreateWindow + time.Minute)
	if _, err := env.r.Pass(context.Background()); err != nil {
		t.Fatalf("Pass: %v", err)
	}
	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatal(err)
	}
	if dep.State != apitypes.StateFailed {
		t.Fatalf("state = %s, want failed", dep.State)
	}
}

func TestPass_UpdatesLastObserved(t *testing.T) {
	env := newTestEnv(t)
	req := happyReq()
	// No restart policy: the pass observes exited and does not restart.
	req.Compose = strings.Replace(req.Compose, "    restart: always\n", "", 1)
	createAndWait(t, env, req)

	cs, _ := env.fake.ListContainers(context.Background(), nil)
	var webID string
	for _, c := range cs {
		if c.Labels["scagent.service"] == "web" {
			webID = c.ID
		}
	}
	env.fake.SetContainerState(webID, "exited", 1)

	if _, err := env.r.Pass(context.Background()); err != nil {
		t.Fatalf("Pass: %v", err)
	}
	svcs, err := env.st.ListServices(context.Background(), "app-1")
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	for _, s := range svcs {
		states[s.Name] = s.State
	}
	if states["web"] != "exited" {
		t.Fatalf("web state = %q, want exited", states["web"])
	}
	if states["db"] != "running" {
		t.Fatalf("db state = %q, want running", states["db"])
	}
}

func TestPass_ContinuesAfterOneDeploymentFails(t *testing.T) {
	env := newTestEnv(t)
	createAndWait(t, env, happyReq())
	req2 := happyReq()
	req2.DeploymentID = "app-2"
	createAndWait(t, env, req2)

	// Kill web in both deployments.
	cs, _ := env.fake.ListContainers(context.Background(), nil)
	for _, c := range cs {
		if c.Labels["scagent.service"] == "web" {
			env.fake.SetContainerState(c.ID, "exited", 1)
		}
	}

	// app-2 has a pending operation: its start fails synchronously with
	// "operation in progress" while app-1's repair proceeds.
	if err := env.st.CreateOperation(context.Background(), state.Operation{
		ID: "op-pending", DeploymentID: "app-2", Kind: apitypes.OpDeploymentStart,
		State: apitypes.OpPending,
	}); err != nil {
		t.Fatal(err)
	}

	report, err := env.r.Pass(context.Background())
	if err != nil {
		t.Fatalf("Pass: %v", err)
	}
	if len(report.Errors) != 1 {
		t.Fatalf("errors = %v, want 1", report.Errors)
	}
	// app-1's web is running again.
	env.e.Wait()
	waitFor(t, func() bool {
		cs, _ := env.fake.ListContainers(context.Background(), nil)
		for _, c := range cs {
			if c.Labels["scagent.deployment"] == "app-1" && c.Labels["scagent.service"] == "web" && c.State == "running" {
				return true
			}
		}
		env.clk.Advance(time.Second) // the start pipeline waits a grace period
		return false
	})
}

func TestRun_StopsOnContextCancel(t *testing.T) {
	env := newTestEnv(t)
	createAndWait(t, env, happyReq())

	ctx, cancel := context.WithCancel(context.Background())
	go env.r.Run(ctx)
	waitFor(t, func() bool { return env.fw.count() >= 1 }) // startup pass
	// Let the startup pass and event subscription settle.
	time.Sleep(20 * time.Millisecond)
	before := runtime.NumGoroutine()
	cancel()
	// Run, watchEvents and the fake's event cleanup goroutine exit.
	waitFor(t, func() bool { return runtime.NumGoroutine() <= before })
}

func TestPause_MakesPassANoOpAndResumes(t *testing.T) {
	env := newTestEnv(t)
	createAndWait(t, env, happyReq())
	if env.r.Paused() {
		t.Fatal("reconciler should start unpaused")
	}

	// Find and kill the web container (Pass would normally repair it).
	cs, err := env.fake.ListContainers(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var webID string
	for _, c := range cs {
		if c.Labels["scagent.service"] == "web" {
			webID = c.ID
		}
	}
	if webID == "" {
		t.Fatal("web container not found")
	}

	env.r.SetPaused(true)
	if !env.r.Paused() {
		t.Fatal("expected paused after SetPaused(true)")
	}
	env.fake.SetContainerState(webID, "exited", 1)

	// A pass while paused must not mutate anything (no repair).
	rep, err := env.r.Pass(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Actions) != 0 {
		t.Fatalf("expected no actions while paused, got %d", len(rep.Actions))
	}
	cs, _ = env.fake.ListContainers(context.Background(), nil)
	for _, c := range cs {
		if c.ID == webID && c.State == "running" {
			t.Fatal("container was repaired while paused")
		}
	}

	// Resume; a pass now repairs the container.
	env.r.SetPaused(false)
	if env.r.Paused() {
		t.Fatal("expected unpaused after SetPaused(false)")
	}
	if _, err := env.r.Pass(context.Background()); err != nil {
		t.Fatalf("Pass: %v", err)
	}
	env.e.Wait()
	waitFor(t, func() bool {
		cs, _ := env.fake.ListContainers(context.Background(), nil)
		for _, c := range cs {
			if c.ID == webID && c.State == "running" {
				return true
			}
		}
		env.clk.Advance(time.Second)
		return false
	})
}

// serviceRow returns the stored row of a service.
func serviceRow(t *testing.T, env *testEnv, name string) state.Service {
	t.Helper()
	svcs, err := env.st.ListServices(context.Background(), "app-1")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range svcs {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no service %s", name)
	return state.Service{}
}

func (env *testEnv) pass(t *testing.T) PassReport {
	t.Helper()
	rep, err := env.r.Pass(context.Background())
	if err != nil {
		t.Fatalf("Pass: %v", err)
	}
	return rep
}

func (env *testEnv) containerID(service string) string {
	cs, _ := env.fake.ListContainers(context.Background(), nil)
	for _, c := range cs {
		if c.Labels["scagent.service"] == service {
			return c.ID
		}
	}
	return ""
}

// A host restart stops every container. One without a restart policy comes
// back if it was running, and stays finished if it had finished.
func TestPass_HostRestartBringsBackWhatWasRunning(t *testing.T) {
	for _, finished := range []bool{false, true} {
		env := newTestEnv(t)
		req := happyReq()
		req.Compose = strings.Replace(req.Compose, "    restart: always\n", "", 1)
		createAndWait(t, env, req)
		web := env.containerID("web")
		if finished {
			env.fake.SetContainerState(web, "exited", 0)
		}
		env.pass(t)
		if serviceRow(t, env, "web").Down {
			t.Fatalf("finished=%v: a service that runs or completed is not down", finished)
		}

		// The host goes down: systemd stops the containers while the agent
		// still runs. That must not be recorded.
		stopping := true
		env.r.deps.HostStopping = func(context.Context) bool { return stopping }
		env.fake.SetContainerState(web, "exited", 0)
		if rep := env.pass(t); len(rep.Actions) != 0 {
			t.Fatalf("acted during the shutdown: %+v", rep.Actions)
		}
		if !finished && serviceRow(t, env, "web").State != "running" {
			t.Fatal("the shutdown was recorded as the service's own exit")
		}

		// A new process after the boot.
		stopping = false
		env.clk.Advance(time.Minute)
		d := env.r.deps
		d.BootTime = env.clk.Now()
		env.r = New(d)
		rep := env.pass(t)
		if finished {
			if hasKind(rep.Actions, ActionStart) || serviceRow(t, env, "web").Down {
				t.Fatalf("a finished job was started again or counted as down: %+v", rep.Actions)
			}
			continue
		}
		if !hasKind(rep.Actions, ActionStart) || !serviceRow(t, env, "web").Down {
			t.Fatalf("web not started after the boot: %+v", rep.Actions)
		}
		env.e.Wait()
	}
}

func TestPass_MarksCrashedServiceDown(t *testing.T) {
	env := newTestEnv(t)
	req := happyReq()
	req.Compose = strings.Replace(req.Compose, "    restart: always\n", "", 1)
	createAndWait(t, env, req)
	env.fake.SetContainerState(env.containerID("web"), "exited", 1)
	env.pass(t)
	if !serviceRow(t, env, "web").Down || serviceRow(t, env, "db").Down {
		t.Fatal("web crashed and db runs: want only web down")
	}
}
