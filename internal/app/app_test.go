// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/config"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/engine"
	"github.com/RestlessDev/simple-container-agent/internal/events"
	"github.com/RestlessDev/simple-container-agent/internal/identity"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/register"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/internal/wireguard"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// ---------------------------------------------------------------------------
// Fakes

// callLog records component calls in order (thread-safe).
type callLog struct {
	mu    sync.Mutex
	calls []string
	ch    chan struct{}
}

func newCallLog() *callLog { return &callLog{ch: make(chan struct{}, 64)} }

func (c *callLog) add(name string) {
	c.mu.Lock()
	c.calls = append(c.calls, name)
	c.mu.Unlock()
	select {
	case c.ch <- struct{}{}:
	default:
	}
}

func (c *callLog) order() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.calls))
	copy(out, c.calls)
	return out
}

func (c *callLog) waitFor(name string, timeout time.Duration) bool {
	return c.waitForN(name, 1, timeout)
}

// waitForN waits until name was called at least n times.
func (c *callLog) waitForN(name string, n int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		got := 0
		for _, call := range c.order() {
			if call == name {
				got++
			}
		}
		if got >= n {
			return true
		}
		select {
		case <-c.ch:
		case <-time.After(10 * time.Millisecond):
		}
	}
	return false
}

func (c *callLog) index(name string) int {
	for i, call := range c.order() {
		if call == name {
			return i
		}
	}
	return -1
}

// fakePodman records calls; Ping succeeds unless failPing is set.
type fakePodman struct {
	log      *callLog
	failPing error
	secrets  []podman.SecretInfo
	networks []podman.NetworkInfo
}

func (f *fakePodman) Ping(ctx context.Context) error {
	f.log.add("podman.ping")
	return f.failPing
}

func (f *fakePodman) ListSecrets(ctx context.Context) ([]podman.SecretInfo, error) {
	f.log.add("podman.listsecrets")
	return f.secrets, nil
}

func (f *fakePodman) RemoveSecret(ctx context.Context, name string) error {
	f.log.add("podman.removesecret")
	return nil
}

func (f *fakePodman) ListNetworks(ctx context.Context) ([]podman.NetworkInfo, error) {
	f.log.add("podman.listnetworks")
	return f.networks, nil
}

func (f *fakePodman) RemoveNetwork(ctx context.Context, name string) error {
	f.log.add("podman.removenetwork")
	return nil
}

// fakeFleet applies the stored bundle.
type fakeFleet struct {
	log       *callLog
	failApply error
}

func (f *fakeFleet) ApplyStored(ctx context.Context) error {
	f.log.add("fleet.apply")
	return f.failApply
}

// fakeFirewall applies the model.
type fakeFirewall struct {
	log       *callLog
	failApply error
	removed   bool
}

func (f *fakeFirewall) Apply(ctx context.Context) error {
	f.log.add("firewall.apply")
	return f.failApply
}

func (f *fakeFirewall) Remove(ctx context.Context) error {
	f.log.add("firewall.remove")
	f.removed = true
	return nil
}

// fakeWG brings the tunnel up and down.
type fakeWG struct {
	log    *callLog
	failUp error
}

func (f *fakeWG) Up(ctx context.Context) error {
	f.log.add("wg.up")
	return f.failUp
}

func (f *fakeWG) Down(ctx context.Context) error {
	f.log.add("wg.down")
	return nil
}

func (f *fakeWG) Status(ctx context.Context) (wireguard.Status, error) {
	return wireguard.Status{Interface: "wg-sca"}, nil
}

// fakeQuota reports quota support.
type fakeQuota struct {
	ok  bool
	why string
}

func (f *fakeQuota) Supported(ctx context.Context) (bool, string) {
	return f.ok, f.why
}

// fakeEngine shuts down; Delete records for decommission tests.
type fakeEngine struct {
	log      *callLog
	failShut error
	failDel  error
	deleted  []string
	delCalls int
	ops      *ops.Service
	// onDelete, when set, finishes the delete operation in the background.
	onDelete func(opID string)
}

func (f *fakeEngine) Shutdown(ctx context.Context) {
	f.log.add("engine.shutdown")
}

func (f *fakeEngine) Delete(ctx context.Context, id string, o engine.DeleteOptions) (apitypes.Operation, error) {
	f.delCalls++
	if f.failDel != nil && f.delCalls == 1 {
		return apitypes.Operation{}, f.failDel
	}
	f.deleted = append(f.deleted, id)
	op, err := f.ops.Start(ctx, id, apitypes.OpDeploymentDelete)
	if err != nil {
		return op, err
	}
	if f.onDelete != nil {
		go f.onDelete(op.ID)
		return op, nil
	}
	return op, f.ops.Succeed(ctx, op.ID, nil)
}

// fakeReconciler runs the loop.
type fakeReconciler struct {
	log *callLog
}

func (f *fakeReconciler) Run(ctx context.Context) {
	f.log.add("reconciler.run")
	<-ctx.Done()
}

// fakeMetrics is a background sampler.
type fakeMetrics struct {
	log *callLog
}

func (f *fakeMetrics) Run(ctx context.Context) {
	f.log.add("metrics.run")
	<-ctx.Done()
}

// fakeWebhooks delivers events.
type fakeWebhooks struct {
	log *callLog
}

func (f *fakeWebhooks) Run(ctx context.Context) {
	f.log.add("webhooks.run")
	<-ctx.Done()
}

// fakeHeartbeat sends heartbeats.
type fakeHeartbeat struct {
	log *callLog
}

func (f *fakeHeartbeat) Run(ctx context.Context) {
	f.log.add("heartbeat.run")
	<-ctx.Done()
}

// fakeConfigPull pulls the fleet config.
type fakeConfigPull struct {
	log *callLog
}

func (f *fakeConfigPull) Run(ctx context.Context) {
	f.log.add("configpull.run")
	<-ctx.Done()
}

// fakeMetricsPush pushes metrics.
type fakeMetricsPush struct {
	log *callLog
}

func (f *fakeMetricsPush) Run(ctx context.Context) {
	f.log.add("metricspush.run")
	<-ctx.Done()
}

// fakeServer serves and shuts down.
type fakeServer struct {
	log      *callLog
	served   bool
	shutdown bool
}

func (f *fakeServer) Serve(ctx context.Context, ln net.Listener) error {
	f.log.add("server.serve")
	f.served = true
	<-ctx.Done()
	return nil
}

func (f *fakeServer) Shutdown(ctx context.Context) error {
	f.log.add("server.shutdown")
	f.shutdown = true
	return nil
}

// fakeNotify records sd_notify states.
type fakeNotify struct {
	mu     sync.Mutex
	states []string
}

func (f *fakeNotify) notify(state string) error {
	f.mu.Lock()
	f.states = append(f.states, state)
	f.mu.Unlock()
	return nil
}

func (f *fakeNotify) last() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.states) == 0 {
		return ""
	}
	return f.states[len(f.states)-1]
}

// fakeIDSource returns scripted host ids.
type fakeIDSource struct{ machine, instance string }

func (f fakeIDSource) Read() (identity.HostIDs, error) {
	return identity.HostIDs{MachineID: f.machine, InstanceID: f.instance}, nil
}

// fakeDisk reports a free percent.
type fakeDisk struct{ pct float64 }

func (f fakeDisk) FreePercent(ctx context.Context) (float64, error) { return f.pct, nil }

// fakeRunner runs host commands.
type fakeRunner struct{}

func (fakeRunner) Run(ctx context.Context, cmd sys.Cmd) (sys.Result, error) {
	return sys.Result{ExitCode: 0, Stdout: []byte("nftables v1.0.0")}, nil
}

// ---------------------------------------------------------------------------
// Test environment

type testEnv struct {
	t     *testing.T
	clk   *sys.FakeClock
	st    *state.Store
	ident *identity.Identity
	reg   *register.IdentityStore
	ops   *ops.Service
	bus   *events.Bus
	order *callLog

	podman *fakePodman
	fleet  *fakeFleet
	fw     *fakeFirewall
	wg     *fakeWG
	quota  *fakeQuota
	engine *fakeEngine
	rec    *fakeReconciler
	hostM  *fakeMetrics
	contM  *fakeMetrics
	web    *fakeWebhooks
	heart  *fakeHeartbeat
	pull   *fakeConfigPull
	push   *fakeMetricsPush
	server *fakeServer
	notify *fakeNotify
	hup    chan os.Signal
	level  *slog.LevelVar

	app *App
	cfg config.Config
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st := testutil.TempStoreClock(t, clk)
	keysDir := filepath.Join(t.TempDir(), "keys")
	ident, _, err := identity.LoadOrCreate(keysDir, testutil.SeededRand(1), clk)
	if err != nil {
		t.Fatalf("identity.LoadOrCreate: %v", err)
	}
	reg := register.NewIdentityStore(st)
	opsSvc := &ops.Service{Store: st, Clock: clk, Rand: testutil.SeededRand(2)}
	bus := events.NewBus(st, clk)
	order := newCallLog()
	level := new(slog.LevelVar)
	level.Set(slog.LevelInfo)
	cfg := config.Default()
	cfg.Agent.DataDir = t.TempDir()
	cfg.Agent.APIPort = 18443

	e := &testEnv{
		t: t, clk: clk, st: st, ident: ident, reg: reg, ops: opsSvc, bus: bus,
		order: order, level: level, cfg: cfg,
		podman: &fakePodman{log: order},
		fleet:  &fakeFleet{log: order},
		fw:     &fakeFirewall{log: order},
		wg:     &fakeWG{log: order},
		quota:  &fakeQuota{ok: true},
		engine: &fakeEngine{log: order, ops: opsSvc},
		rec:    &fakeReconciler{log: order},
		hostM:  &fakeMetrics{log: order},
		contM:  &fakeMetrics{log: order},
		web:    &fakeWebhooks{log: order},
		heart:  &fakeHeartbeat{log: order},
		pull:   &fakeConfigPull{log: order},
		push:   &fakeMetricsPush{log: order},
		server: &fakeServer{log: order},
		notify: &fakeNotify{},
		hup:    make(chan os.Signal, 1),
	}
	e.app = e.build()
	return e
}

// build assembles the App from the env's fakes.
func (e *testEnv) build() *App {
	return New(Deps{
		Cfg:         e.cfg,
		Log:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		Clock:       e.clk,
		Rnd:         testutil.SeededRand(3),
		Store:       e.st,
		Identity:    e.ident,
		Reg:         e.reg,
		IDSource:    fakeIDSource{machine: "m1", instance: "i-1"},
		Podman:      e.podman,
		Fleet:       e.fleet,
		Firewall:    e.fw,
		WG:          e.wg,
		Quota:       e.quota,
		Engine:      e.engine,
		Reconciler:  e.rec,
		HostMetrics: e.hostM,
		ContMetrics: e.contM,
		Bus:         e.bus,
		Webhooks:    e.web,
		Heartbeat:   e.heart,
		ConfigPull:  e.pull,
		MetricsPush: e.push,
		Server:      e.server,
		Notify:      e.notify.notify,
		HUP:         e.hup,
		Level:       e.level,
		ListenAddr:  "127.0.0.1:0",
		Runner:      fakeRunner{},
		Disk:        fakeDisk{pct: 42},
	})
}

// register stores a registration in the identity store.
func (e *testEnv) register() {
	pub, _, err := ed25519.GenerateKey(testutil.SeededRand(4))
	if err != nil {
		e.t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	rec := state.Identity{
		AgentID:         "agt_test",
		CPURL:           "https://cp.example.com",
		CPKeys:          []state.CPKey{{ID: "k1", Ed25519: base64.StdEncoding.EncodeToString(pub), Role: "admin"}},
		TLSClientSPKI:   []string{"sha256:01ce8340469c784d6b3aa0a2e59647f213805173b4c31a2f7757655435b66320"},
		TunnelIP:        "10.77.0.7",
		OverlayCIDR:     "10.77.0.0/16",
		TunnelMode:      "wireguard",
		MachineID:       "m1",
		CloudInstanceID: "i-1",
		RegisteredAt:    e.clk.Now().UTC(),
	}
	if err := e.reg.Set(context.Background(), rec); err != nil {
		e.t.Fatalf("reg.Set: %v", err)
	}
}

// start runs Start and fails the test on error.
func (e *testEnv) start() {
	e.t.Helper()
	if err := e.app.Start(context.Background()); err != nil {
		e.t.Fatalf("app.Start: %v", err)
	}
}

// stop runs Stop with a bounded context.
func (e *testEnv) stop() {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.app.Stop(ctx); err != nil {
		e.t.Fatalf("app.Stop: %v", err)
	}
}

// ---------------------------------------------------------------------------
// App lifecycle tests

func TestApp_StartOrder(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	e.start()
	defer e.stop()

	// Wait for the listener and the reconciler pass (both start in
	// goroutines at steps 9-10).
	if !e.order.waitFor("server.serve", 2*time.Second) {
		t.Fatalf("listener never opened: %v", e.order.order())
	}
	if !e.order.waitFor("reconciler.run", 2*time.Second) {
		t.Fatalf("reconciler never started: %v", e.order.order())
	}

	// The deterministic prefix: podman < fleet < firewall < wg < quota
	// < server. The reconciler pass (step 10) runs concurrently with
	// the listener, so only its lower bound (after the firewall) is
	// asserted; the background loops run in goroutines too.
	order := e.order.order()
	names := []string{"podman.ping", "fleet.apply", "firewall.apply", "wg.up", "server.serve"}
	last := -1
	for _, n := range names {
		idx := e.order.index(n)
		if idx < 0 {
			t.Fatalf("call %q missing from %v", n, order)
		}
		if idx <= last {
			t.Fatalf("call %q at %d not after %d in %v", n, idx, last, order)
		}
		last = idx
	}
	// The reconciler pass (published ports) starts only after the
	// firewall is up.
	if e.order.index("reconciler.run") < e.order.index("firewall.apply") {
		t.Fatalf("reconciler started before the firewall: %v", order)
	}
}

// Interrupted operations are closed after the upgrade recovery had its
// chance and before the API can start new ones.
func TestApp_ClosesInterruptedOpsBetweenRecoveryAndListener(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	e.app.deps.RecoverUpgrade = func(context.Context) error { e.order.add("recover"); return nil }
	e.app.deps.FailInterruptedOps = func(context.Context) error { e.order.add("close-ops"); return nil }
	e.start()
	defer e.stop()
	if !e.order.waitFor("server.serve", 2*time.Second) {
		t.Fatalf("listener never opened: %v", e.order.order())
	}
	r, c, s := e.order.index("recover"), e.order.index("close-ops"), e.order.index("server.serve")
	if r < 0 || c < r || s < c {
		t.Fatalf("want recover < close-ops < server.serve, got %v", e.order.order())
	}
}

func TestApp_FleetConfigAppliedBeforeAPIListenerOpens(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	e.start()
	defer e.stop()
	if !e.order.waitFor("server.serve", 2*time.Second) {
		t.Fatalf("listener never opened: %v", e.order.order())
	}
	if e.order.index("fleet.apply") >= e.order.index("server.serve") {
		t.Fatalf("fleet config not applied before the listener: %v", e.order.order())
	}
}

func TestApp_FleetConfigAppliedBeforePublishedPortsOpen(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	e.start()
	defer e.stop()
	if !e.order.waitFor("reconciler.run", 2*time.Second) {
		t.Fatalf("reconciler never started: %v", e.order.order())
	}
	fleet, fw, rec := e.order.index("fleet.apply"), e.order.index("firewall.apply"), e.order.index("reconciler.run")
	if fleet < 0 || fw < 0 || rec < 0 || !(fleet < fw && fw < rec) {
		t.Fatalf("expected fleet < firewall < reconciler, got %v", e.order.order())
	}
}

func TestApp_StartsFromLastGoodConfigWhenCPUnreachable(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	// The config puller "fails" (CP unreachable) but nothing waits for
	// the network: the stored bundle is applied and the listener opens.
	e.start()
	defer e.stop()
	if !e.order.waitFor("server.serve", 2*time.Second) {
		t.Fatalf("listener never opened: %v", e.order.order())
	}
	if e.order.index("fleet.apply") < 0 {
		t.Fatalf("stored fleet config not applied: %v", e.order.order())
	}
}

func TestApp_NoUnauthenticatedHealthRoute(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	// The real server speaks TLS with the agent's cert; present a
	// client cert whose Ed25519 key is in the pinned key set (mTLS)
	// but send no signature headers — the point is the auth gate, not
	// the cert.
	clientPub, clientPriv, err := ed25519.GenerateKey(testutil.SeededRand(6))
	if err != nil {
		t.Fatal(err)
	}
	clientCert := selfSignedClientCert(t, clientPriv, e.clk)
	keys := sign.NewKeySet()
	keys.Replace([]sign.PinnedKey{{ID: "client", Pub: clientPub, Role: sign.RoleAdmin}})
	real := apiserver.New(apiserver.Options{
		Cert:    e.ident.TLS,
		Keys:    keys,
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		Clock:   e.clk,
		Version: "test",
		Rnd:     testutil.SeededRand(5),
		Nonces:  sign.NewNonceCache(e.clk, sign.DefaultWindow, 4096),
		Idem:    e.st,
		Ops:     e.ops,
	})
	e.server = &fakeServer{log: e.order}
	e.app = New(Deps{
		Cfg: e.cfg, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Clock: e.clk, Rnd: testutil.SeededRand(3), Store: e.st,
		Identity: e.ident, Reg: e.reg, IDSource: fakeIDSource{machine: "m1", instance: "i-1"},
		Podman: e.podman, Fleet: e.fleet, Firewall: e.fw, WG: e.wg, Quota: e.quota,
		Engine: e.engine, Reconciler: e.rec, HostMetrics: e.hostM, ContMetrics: e.contM,
		Bus: e.bus, Webhooks: e.web, Heartbeat: e.heart, ConfigPull: e.pull,
		MetricsPush: e.push, Server: real, Notify: e.notify.notify, HUP: e.hup,
		Level: e.level, ListenAddr: "127.0.0.1:0", Runner: fakeRunner{}, Disk: fakeDisk{pct: 42},
	})
	e.start()
	defer e.stop()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true,
		Certificates:       []tls.Certificate{clientCert},
	}}}
	addr := e.app.Listener().Addr().String()
	for _, path := range []string{"/", "/healthz", "/livez", "/v1/agent/info", "/v1/agent/health"} {
		resp, err := client.Get("https://" + addr + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("GET %s = %d, want 401", path, resp.StatusCode)
		}
	}
}

func TestApp_IdentityMismatchExit5StartsNothing(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	// The host ids changed (cloned VM): Start must refuse before
	// anything else runs.
	e.app = New(Deps{
		Cfg: e.cfg, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Clock: e.clk, Rnd: testutil.SeededRand(3), Store: e.st,
		Identity: e.ident, Reg: e.reg, IDSource: fakeIDSource{machine: "m2", instance: "i-1"},
		Podman: e.podman, Fleet: e.fleet, Firewall: e.fw, WG: e.wg, Quota: e.quota,
		Engine: e.engine, Reconciler: e.rec, HostMetrics: e.hostM, ContMetrics: e.contM,
		Bus: e.bus, Webhooks: e.web, Heartbeat: e.heart, ConfigPull: e.pull,
		MetricsPush: e.push, Server: e.server, Notify: e.notify.notify, HUP: e.hup,
		Level: e.level, ListenAddr: "127.0.0.1:0", Runner: fakeRunner{}, Disk: fakeDisk{pct: 42},
	})
	err := e.app.Start(context.Background())
	if !errors.Is(err, ErrIdentityMismatch) {
		t.Fatalf("Start = %v, want ErrIdentityMismatch", err)
	}
	if len(e.order.order()) != 0 {
		t.Fatalf("components started despite mismatch: %v", e.order.order())
	}
}

func TestApp_UnregisteredExit3(t *testing.T) {
	e := newTestEnv(t)
	err := e.app.Start(context.Background())
	if !errors.Is(err, ErrNotRegistered) {
		t.Fatalf("Start = %v, want ErrNotRegistered", err)
	}
	if len(e.order.order()) != 0 {
		t.Fatalf("components started despite no registration: %v", e.order.order())
	}
}

func TestApp_FailsClosedWhenFirewallFails(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	e.fw.failApply = errors.New("nft: permission denied")
	err := e.app.Start(context.Background())
	if err == nil {
		t.Fatal("Start succeeded despite firewall failure")
	}
	if e.server.served {
		t.Fatal("API listener opened despite firewall failure")
	}
}

func TestApp_ShutdownDoesNotStopContainers(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	e.start()
	e.stop()
	for _, call := range e.order.order() {
		if strings.Contains(call, "stop") || strings.Contains(call, "remove") {
			t.Fatalf("shutdown touched containers: %v", e.order.order())
		}
	}
}

func TestApp_ShutdownWithinTimeout(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	e.start()
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		done <- e.app.Stop(ctx)
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Stop: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Stop did not return within the deadline")
	}
}

func TestApp_ReadyNotifyAfterListen(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	e.start()
	defer e.stop()
	if !e.order.waitFor("server.serve", 2*time.Second) {
		t.Fatalf("listener never opened: %v", e.order.order())
	}
	if got := e.notify.last(); got != "READY=1" {
		t.Fatalf("sd_notify = %q, want READY=1", got)
	}
}

func TestApp_SIGHUPReloadsLogLevelOnly(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	e.start()
	defer e.stop()
	// Wait for the startup goroutines so the snapshot is stable.
	if !e.order.waitFor("server.serve", 2*time.Second) {
		t.Fatalf("listener never opened: %v", e.order.order())
	}
	if !e.order.waitFor("reconciler.run", 2*time.Second) {
		t.Fatalf("reconciler never started: %v", e.order.order())
	}
	// The background loops start on goroutines; wait until every
	// startup component has logged so the before/after snapshot is
	// stable (a stray late-starting loop makes the comparison flaky).
	for comp, n := range map[string]int{
		"metrics.run": 2, "webhooks.run": 1, "heartbeat.run": 1,
		"configpull.run": 1, "metricspush.run": 1,
	} {
		if !e.order.waitForN(comp, n, 2*time.Second) {
			t.Fatalf("startup component %s never started %d times: %v", comp, n, e.order.order())
		}
	}
	before := e.order.order()
	t.Setenv("SCA_LOG_LEVEL", "debug")
	e.hup <- os.Interrupt
	deadline := time.Now().Add(2 * time.Second)
	for e.level.Level() != slog.LevelDebug && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if e.level.Level() != slog.LevelDebug {
		t.Fatalf("log level = %v, want debug after SIGHUP", e.level.Level())
	}
	// Nothing else restarted: the call log is unchanged.
	if got := e.order.order(); len(got) != len(before) {
		t.Fatalf("SIGHUP restarted components: before %v after %v", before, got)
	}
}

// ---------------------------------------------------------------------------
// Doctor, config check, version

func TestDoctor_ReportsEachCheck(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	checks := e.app.Doctor(context.Background())
	names := map[string]bool{}
	for _, c := range checks {
		names[c.Name] = true
	}
	for _, want := range []string{"podman", "state", "identity", "registered", "nft", "wireguard", "quota", "disk"} {
		if !names[want] {
			t.Fatalf("doctor missing check %q (got %v)", want, names)
		}
	}
}

func TestConfigCheck_PrintsErrorsWithLineNumbers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scagent.yaml")
	content := "agent:\n  api_port: 8443\nports:\n  range: [20000, 10000]\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	problems, err := ConfigCheck(path, func(string) string { return "" })
	if err != nil {
		t.Fatalf("ConfigCheck: %v", err)
	}
	if len(problems) == 0 {
		t.Fatal("ConfigCheck found no problems in an invalid config")
	}
	joined := strings.Join(problems, "\n")
	if !strings.Contains(joined, "ports.range") {
		t.Fatalf("problems do not mention ports.range: %s", joined)
	}
	if !strings.Contains(joined, ":4:") {
		t.Fatalf("problems do not carry a line number: %s", joined)
	}
}

func TestVersion_Output(t *testing.T) {
	v := versionString()
	if !strings.Contains(v, "dev") && !strings.Contains(v, "(") {
		t.Fatalf("version output %q looks wrong", v)
	}
}

// ---------------------------------------------------------------------------
// Decommission

func TestDecommission_DeletesAllDeploymentsAndWipesIdentity(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	// A deployment in the state store.
	dep := state.Deployment{
		ID: "dep1", State: "running", Desired: "running", Revision: 1,
		SpecJSON: []byte(`{"services":{"web":{"image":"nginx"}}}`),
	}
	if err := e.st.CreateDeployment(context.Background(), dep); err != nil {
		t.Fatal(err)
	}
	keysDir := filepath.Join(e.cfg.Agent.DataDir, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}

	d := &Decommissioner{
		Store: e.st, Engine: e.engine, Podman: e.podman, Firewall: e.fw,
		WG: e.wg, Identity: e.ident, Reg: e.reg, Ops: e.ops,
		DataDir: e.cfg.Agent.DataDir, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	op, err := d.Decommission(context.Background())
	if err != nil {
		t.Fatalf("Decommission: %v", err)
	}
	if err := waitForDecommission(context.Background(), e.ops, op.ID, 5*time.Second); err != nil {
		t.Fatalf("wait: %v", err)
	}
	if len(e.engine.deleted) != 1 || e.engine.deleted[0] != "dep1" {
		t.Fatalf("engine.Delete calls = %v, want [dep1]", e.engine.deleted)
	}
	if _, ok, _ := e.reg.Get(context.Background()); ok {
		t.Fatal("identity row still present after decommission")
	}
	if _, err := os.Stat(keysDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("keys dir still present after decommission: %v", err)
	}
}

func TestDecommission_LeavesNoScagentNftTable(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	d := &Decommissioner{
		Store: e.st, Engine: e.engine, Podman: e.podman, Firewall: e.fw,
		WG: e.wg, Identity: e.ident, Reg: e.reg, Ops: e.ops,
		DataDir: e.cfg.Agent.DataDir, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	op, err := d.Decommission(context.Background())
	if err != nil {
		t.Fatalf("Decommission: %v", err)
	}
	if err := waitForDecommission(context.Background(), e.ops, op.ID, 5*time.Second); err != nil {
		t.Fatalf("wait: %v", err)
	}
	if !e.fw.removed {
		t.Fatal("firewall table was not removed")
	}
	if e.order.index("wg.down") < 0 {
		t.Fatal("wireguard was not brought down")
	}
}

func TestDecommission_ThenRegisterAgainWithNewCode(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	d := &Decommissioner{
		Store: e.st, Engine: e.engine, Podman: e.podman, Firewall: e.fw,
		WG: e.wg, Identity: e.ident, Reg: e.reg, Ops: e.ops,
		DataDir: e.cfg.Agent.DataDir, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	op, err := d.Decommission(context.Background())
	if err != nil {
		t.Fatalf("Decommission: %v", err)
	}
	if err := waitForDecommission(context.Background(), e.ops, op.ID, 5*time.Second); err != nil {
		t.Fatalf("wait: %v", err)
	}
	// A fresh registration can be stored again.
	rec := state.Identity{
		AgentID: "agt_new", CPURL: "https://cp.example.com",
		TunnelIP: "10.77.0.8", TunnelMode: "wireguard",
		MachineID: "m1", CloudInstanceID: "i-1", RegisteredAt: e.clk.Now().UTC(),
	}
	if err := e.reg.Set(context.Background(), rec); err != nil {
		t.Fatalf("re-register: %v", err)
	}
	got, ok, err := e.reg.Get(context.Background())
	if err != nil || !ok || got.AgentID != "agt_new" {
		t.Fatalf("re-registration not stored: ok=%v id=%q err=%v", ok, got.AgentID, err)
	}
}

func TestDecommission_PartialFailureIsRetryable(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	dep := state.Deployment{
		ID: "dep1", State: "running", Desired: "running", Revision: 1,
		SpecJSON: []byte(`{"services":{"web":{"image":"nginx"}}}`),
	}
	if err := e.st.CreateDeployment(context.Background(), dep); err != nil {
		t.Fatal(err)
	}
	e.engine.failDel = errors.New("podman: transient")
	d := &Decommissioner{
		Store: e.st, Engine: e.engine, Podman: e.podman, Firewall: e.fw,
		WG: e.wg, Identity: e.ident, Reg: e.reg, Ops: e.ops,
		DataDir: e.cfg.Agent.DataDir, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	op, err := d.Decommission(context.Background())
	if err != nil {
		t.Fatalf("Decommission: %v", err)
	}
	if err := waitForDecommission(context.Background(), e.ops, op.ID, 5*time.Second); err == nil {
		t.Fatal("first decommission succeeded despite the engine failure")
	}
	// Retry: the transient failure is gone, the wipe completes.
	e.engine.failDel = nil
	op2, err := d.Decommission(context.Background())
	if err != nil {
		t.Fatalf("Decommission retry: %v", err)
	}
	if err := waitForDecommission(context.Background(), e.ops, op2.ID, 5*time.Second); err != nil {
		t.Fatalf("retry wait: %v", err)
	}
	if _, ok, _ := e.reg.Get(context.Background()); ok {
		t.Fatal("identity row still present after retry")
	}
}

// selfSignedClientCert builds a self-signed Ed25519 client certificate
// (ClientAuth EKU) for the mTLS probe.
func selfSignedClientCert(t *testing.T, priv ed25519.PrivateKey, clk sys.Clock) tls.Certificate {
	t.Helper()
	now := clk.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-client"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(testutil.SeededRand(7), tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}
