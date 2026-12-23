// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/config"
	"github.com/RestlessDev/simple-container-agent/internal/identity"
	"github.com/RestlessDev/simple-container-agent/internal/metrics/push"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/register"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/client"
)

// podmanSocket serves just enough of the Podman API for an idle agent:
// it answers pings and has no containers.
func podmanSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "sca") // t.TempDir may exceed the socket path limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "podman.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/json") {
			_, _ = w.Write([]byte("[]"))
			return
		}
		_, _ = w.Write([]byte("OK"))
	}))
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return path
}

func productionConfig(t *testing.T) config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.Agent.DataDir = t.TempDir()
	cfg.Agent.RuntimeDir = t.TempDir()
	cfg.Podman.Socket = podmanSocket(t)
	cfg.Wireguard.AllowDirect = true
	return cfg
}

// newProduction wires the agent as main does, registered with a control
// plane that signs with the returned key. Nothing is started: no test here
// may reach a step that changes the host's firewall or network.
func newProduction(t *testing.T, cfg config.Config) (*App, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	st, err := state.Open(ctx, filepath.Join(cfg.Agent.DataDir, "state.db"), sys.RealClock{})
	if err != nil {
		t.Fatal(err)
	}
	err = errors.Join(st.SetIdentity(ctx, state.Identity{
		AgentID: "agt_test", CPURL: "https://cp.example.com", TunnelMode: "direct", TunnelIP: "10.77.0.7", RegisteredAt: time.Now(),
		TLSClientSPKI: []string{"sha256:00"},
		CPKeys: []state.CPKey{
			{ID: "bad-key", Ed25519: "%", Role: "admin"},
			{ID: "bad-role", Ed25519: base64.StdEncoding.EncodeToString(pub), Role: "root"},
			{ID: "k1", Ed25519: base64.StdEncoding.EncodeToString(pub), Role: "admin"},
		},
	}), st.Close())
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewProduction(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.deps.Store.Close() })
	return a, priv
}

// serveAPI serves the agent's real API, with its own TLS and signature
// checks, on a local port.
func serveAPI(t *testing.T, a *App, priv ed25519.PrivateKey) (*client.Client, func(pin string) *client.Client) {
	t.Helper()
	// Not httptest: it adds a certificate of its own.
	s := a.deps.Server.(*apiserver.Server)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", s.TLSConfig())
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: s.Handler(), ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	withPin := func(pin string) *client.Client {
		c, err := client.New(client.Options{
			BaseURL: "https://" + ln.Addr().String(), AgentSPKIPin: pin, SignKey: priv, KeyID: "k1",
			ClientCert: selfSignedClientCert(t, priv, sys.RealClock{}),
		})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	_, pin := a.deps.Identity.Current()
	return withPin(pin), withPin
}

func TestProduction_API(t *testing.T) {
	cfg := productionConfig(t)
	cfg.Features.Exec = true
	a, priv := newProduction(t, cfg)
	c, _ := serveAPI(t, a, priv)
	ctx := context.Background()
	_, pin := a.deps.Identity.Current()

	info, err := c.AgentInfo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.AgentID != "agt_test" || info.PublicKeys.TLSSPKI != pin ||
		info.Tunnel.IP != "10.77.0.7" || info.Host.MemoryBytes <= 0 || info.Host.DiskBytes <= 0 || info.Host.Kernel == "" {
		t.Errorf("info = %+v", info)
	}
	if !slices.Contains(info.Features, "exec") {
		t.Errorf("features = %v, want exec", info.Features)
	}

	health, err := c.AgentHealth(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !health.Checks["podman"].OK || !health.Checks["fleet_config"].OK {
		t.Errorf("health = %+v", health)
	}
	if capa, err := c.Capacity(ctx); err != nil || capa.Total.MemoryBytes <= 0 {
		t.Errorf("capacity = %+v, %v", capa, err)
	}
	if _, err := c.WireGuard(ctx); err == nil {
		t.Error("a direct-mode agent reported a tunnel")
	}
	if hr, err := c.HostRestart(ctx); err != nil || hr.State == "" {
		t.Errorf("host restart = %+v, %v", hr, err)
	}

	if err := os.WriteFile(filepath.Join(cfg.Agent.DataDir, "agent.log"), []byte("one\ntwo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lines, err := c.AgentLogs(ctx, client.LogOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for l := range lines {
		got = append(got, l.Line)
	}
	if !slices.Equal(got, []string{"one", "two"}) {
		t.Errorf("agent logs = %q", got)
	}

	if l, err := c.ListDeployments(ctx, client.ListOptions{}); err != nil || len(l.Items) != 0 {
		t.Errorf("deployments = %+v, %v", l, err)
	}
	if rows, err := c.ListHostnames(ctx); err != nil || len(rows) != 0 {
		t.Errorf("hostnames = %+v, %v", rows, err)
	}
	if _, err := c.DeploymentMetrics(ctx, "nope"); err == nil {
		t.Error("metrics of an unknown deployment")
	}
	if _, err := c.PutConfig(ctx, apitypes.SignedBundle{SignedBy: "k1", Signature: "AAAA"}); err == nil {
		t.Error("a fleet config with a bad signature was applied")
	}
	if _, err := c.Upgrade(ctx, apitypes.UpgradeRequest{}); err == nil {
		t.Error("an empty upgrade request was accepted")
	}
}

// The control plane switches to the new pin when it gets the response
// (guide §18.3), so the agent must serve the new certificate from then on.
func TestProduction_RotateKeyServesTheNewCertificate(t *testing.T) {
	a, priv := newProduction(t, productionConfig(t))
	c, withPin := serveAPI(t, a, priv)
	ctx := context.Background()
	_, old := a.deps.Identity.Current()
	rot, err := c.RotateKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rot.TLSSPKI == "" || rot.TLSSPKI == old {
		t.Fatalf("new pin %q, old pin %q", rot.TLSSPKI, old)
	}
	// The swap follows the response, so allow it a moment.
	var info *apitypes.AgentInfo
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if info, err = withPin(rot.TLSSPKI).AgentInfo(ctx); err == nil || time.Now().After(deadline) {
			break
		}
	}
	if err != nil {
		t.Fatalf("a client with the new pin: %v", err)
	}
	if info.PublicKeys.TLSSPKI != rot.TLSSPKI {
		t.Errorf("info reports pin %q, want %q", info.PublicKeys.TLSSPKI, rot.TLSSPKI)
	}
	if _, err := withPin(old).AgentInfo(ctx); err == nil {
		t.Error("a client with the old pin can still connect")
	}
}

func TestProduction_Heartbeat(t *testing.T) {
	a, _ := newProduction(t, productionConfig(t))
	ctx := context.Background()
	for _, d := range []state.Deployment{
		{ID: "ok", State: apitypes.StateRunning, IDMapIndex: -1},
		{ID: "down", State: apitypes.StateRunning, IDMapIndex: -1},
		{ID: "off", State: "stopped", IDMapIndex: -1},
	} {
		if err := errors.Join(a.deps.Store.CreateDeployment(ctx, d),
			a.deps.Store.UpsertService(ctx, state.Service{DeploymentID: d.ID, Name: "web"}),
			a.deps.Store.UpdateServiceState(ctx, d.ID, "web", "", d.ID != "ok")); err != nil {
			t.Fatal(err)
		}
	}
	hb := a.deps.Heartbeat.(*register.Heartbeater)
	if hb.Interval() != register.DefaultHeartbeatInterval {
		t.Errorf("interval = %v", hb.Interval())
	}
	s := hb.State()
	if want := (apitypes.HeartbeatDeployments{Total: 3, Running: 2, Degraded: 1}); s.Deployments != want {
		t.Errorf("deployments = %+v, want %+v", s.Deployments, want)
	}
	if s.Version == "" || s.Health == "" || s.DegradedReasons == nil || s.Capacity.MemoryFreeBytes <= 0 {
		t.Errorf("state = %+v", s)
	}
	if _, ok := a.deps.MetricsPush.(*push.Pusher).Host(); ok {
		t.Error("a host sample before the first collection")
	}
}

func TestProduction_StartupHooksAndEnvironment(t *testing.T) {
	a, _ := newProduction(t, productionConfig(t))
	ctx := context.Background()
	if err := a.deps.Store.CreateOperation(ctx, state.Operation{ID: "op1", Kind: "deployment.create", State: apitypes.OpRunning}); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(a.deps.RecoverUpgrade(ctx), a.deps.FailInterruptedOps(ctx), a.deps.Fleet.ApplyStored(ctx)); err != nil {
		t.Fatal(err)
	}
	if op, err := a.deps.Store.GetOperation(ctx, "op1"); err != nil || op.State != apitypes.OpFailed {
		t.Errorf("operation left by the last process: %+v, %v; want failed", op, err)
	}
	if err := a.deps.Fleet.(registerApplier).LoadCPKeys(ctx); err != nil {
		t.Error(err)
	}
	if _, _, err := a.deps.Fleet.(registerApplier).Apply(ctx, []byte("{}"), "test"); err == nil {
		t.Error("an unsigned bundle was applied")
	}
	for _, c := range a.Doctor(ctx) {
		if c.Name == "podman" && !c.OK || c.Name == "registered" && c.Detail != "registered" || c.Name == "disk" && !c.OK {
			t.Errorf("doctor: %+v", c)
		}
	}
}

func TestProduction_WiringErrors(t *testing.T) {
	for name, block := range map[string]string{
		"state": "state.db", "keys": "keys", "at-rest key": "atrest.key", "audit log": "audit.log",
	} {
		t.Run(name, func(t *testing.T) {
			cfg := productionConfig(t)
			cfg.Features.PersistSecrets = true
			path := filepath.Join(cfg.Agent.DataDir, block)
			var err error
			if block == "keys" {
				err = os.WriteFile(path, nil, 0o600)
			} else {
				err = os.Mkdir(path, 0o700)
			}
			if err != nil {
				t.Fatal(err)
			}
			if a, err := NewProduction(cfg, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
				_ = a.deps.Store.Close()
				t.Fatal("wired up")
			}
		})
	}
}

func TestProduction_InsecureCPAndLevels(t *testing.T) {
	cfg := productionConfig(t)
	cfg.CP.Insecure = true
	cfg.LogLevel = "loud"
	a, _ := newProduction(t, cfg)
	if a.deps.Level.Level() != slog.LevelInfo {
		t.Errorf("level = %v, want info for an unknown name", a.deps.Level.Level())
	}
}

func TestUpdateEnvKnobs(t *testing.T) {
	if hosts, insecure, keys := updateEnvKnobs(); hosts != nil || insecure || keys != nil {
		t.Fatalf("defaults: %v %v %v", hosts, insecure, keys)
	}
	key := make([]byte, ed25519.PublicKeySize)
	t.Setenv("SCA_UPDATE_ALLOWED_HOSTS", "a.example, ,b.example")
	t.Setenv("SCA_UPDATE_INSECURE", "1")
	t.Setenv("SCA_UPDATE_EXTRA_KEYS", "%,AAAA, "+base64.StdEncoding.EncodeToString(key))
	hosts, insecure, keys := updateEnvKnobs()
	if !slices.Equal(hosts, []string{"a.example", "b.example"}) || !insecure || len(keys) != 1 {
		t.Fatalf("got %v %v %d keys", hosts, insecure, len(keys))
	}
}

func TestStateAdapters(t *testing.T) {
	st, ctx := testutil.TempStore(t), context.Background()
	quota := int64(5 << 30)
	spec, err := json.Marshal(apitypes.DeploymentRequest{Resources: &apitypes.Resources{DiskQuotaBytes: &quota}})
	if err != nil {
		t.Fatal(err)
	}
	for id, s := range map[string][]byte{"limited": spec, "free": []byte("{}"), "broken": []byte("[")} {
		if err := st.CreateDeployment(ctx, state.Deployment{ID: id, SpecJSON: s, IDMapIndex: -1}); err != nil {
			t.Fatal(err)
		}
	}
	ids, err := deploymentSource{st}.ListDeploymentIDs(ctx)
	if err != nil || !slices.Equal(ids, []string{"broken", "free", "limited"}) {
		t.Errorf("ids = %v, %v", ids, err)
	}
	for id, want := range map[string]int64{"limited": quota, "free": 0} {
		if n, err := (diskLimitSource{st}).DiskLimit(ctx, id); err != nil || n != want {
			t.Errorf("limit of %s = %d, %v; want %d", id, n, err, want)
		}
	}
	for _, id := range []string{"broken", "missing"} {
		if _, err := (diskLimitSource{st}).DiskLimit(ctx, id); err == nil {
			t.Errorf("limit of %s: no error", id)
		}
	}
	for id, want := range map[string]bool{"free": true, "missing": false} {
		if ok, err := (deploymentExists{st}).Exists(ctx, id); err != nil || ok != want {
			t.Errorf("Exists(%s) = %v, %v", id, ok, err)
		}
	}
	_ = st.Close()
	if _, err := (deploymentExists{st}).Exists(ctx, "free"); err == nil {
		t.Error("Exists on a closed database: no error")
	}
	if _, err := (deploymentSource{st}).ListDeploymentIDs(ctx); err == nil {
		t.Error("ListDeploymentIDs on a closed database: no error")
	}
}

func TestIdentityInfo_Unregistered(t *testing.T) {
	i := identityInfo{reg: register.NewIdentityStore(testutil.TempStore(t))}
	if i.AgentID() != "" || i.Tunnel().Mode != "direct" {
		t.Errorf("agent id %q, tunnel %+v", i.AgentID(), i.Tunnel())
	}
}

func TestAgentLogs_MissingFileAndCancel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.log")
	ch, err := agentLogs{path}.Logs(context.Background(), "agent", podman.LogOptions{})
	if _, open := <-ch; err == nil || open {
		t.Fatal("a missing log file is no error")
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("x\n", 100)), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ch, err = agentLogs{path}.Logs(ctx, "agent", podman.LogOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	n := 0
	for range ch {
		n++
	}
	if n == 100 {
		t.Fatal("read on after cancel")
	}
}

func TestHostInfo_MissingDataDir(t *testing.T) {
	cfg := config.Default()
	cfg.Agent.DataDir = filepath.Join(t.TempDir(), "gone")
	h := newHostInfo(cfg)
	if _, err := h.FreePercent(context.Background()); err == nil {
		t.Error("free percent of a missing directory")
	}
	if h.Host().DiskBytes != 0 {
		t.Error("disk size of a missing directory")
	}
}

// ---------------------------------------------------------------------------
// Startup failures

func TestApp_StartFailures(t *testing.T) {
	boom := errors.New("boom")
	for name, tc := range map[string]struct {
		break_ func(*testEnv)
		want   string
	}{
		"fleet config": {func(e *testEnv) { e.fleet.failApply = boom }, "apply stored fleet config"},
		"wireguard":    {func(e *testEnv) { e.wg.failUp = boom }, "wireguard up"},
		"listener":     {func(e *testEnv) { e.app.deps.ListenAddr = "nowhere" }, "api listener"},
		"state":        {func(e *testEnv) { _ = e.st.Close() }, "read registration"},
		"host ids":     {func(e *testEnv) { e.app.deps.IDSource = brokenIDs{} }, "clone-safety"},
		"no tunnel IP": {func(e *testEnv) {
			e.app.deps.ListenAddr = ""
			rec, _, _ := e.reg.Get(context.Background())
			rec.TunnelIP = ""
			if err := e.reg.Set(context.Background(), rec); err != nil {
				e.t.Fatal(err)
			}
		}, "no tunnel IP"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			e.register()
			tc.break_(e)
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			err := e.app.Start(ctx)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if e.app.Started() || e.app.Listener() != nil || e.order.index("server.serve") >= 0 {
				t.Fatal("the API opened")
			}
		})
	}
}

type brokenIDs struct{}

func (brokenIDs) Read() (identity.HostIDs, error) {
	return identity.HostIDs{}, errors.New("no machine id")
}

func TestApp_PodmanRetry(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	e.podman.failPing = errors.New("connection refused")
	done := make(chan error, 1)
	go func() { done <- e.app.Start(context.Background()) }()
	deadline := time.After(20 * time.Second)
	for {
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "podman unreachable after 60 s") {
				t.Fatalf("err = %v", err)
			}
			pings := 0
			for _, c := range e.order.order() {
				if c == "podman.ping" {
					pings++
				}
			}
			if pings < 5 {
				t.Fatalf("%d pings in 60 s, want retries", pings)
			}
			return
		case <-deadline:
			t.Fatal("Start did not give up")
		case <-time.After(time.Millisecond):
			e.clk.Advance(time.Second)
		}
	}
}

func TestApp_PodmanRetryStopsOnCancel(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	e.podman.failPing = errors.New("connection refused")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := e.app.stepPodman(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

// Recovery errors, a missing quota and a failed sd_notify are logged; the
// agent still comes up, with its optional loops.
func TestApp_StartsDegraded(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	e.quota.ok = false
	boom := func(context.Context) error { return errors.New("boom") }
	e.app.deps.RecoverUpgrade, e.app.deps.FailInterruptedOps = boom, boom
	loops := newCallLog()
	e.app.deps.Backups, e.app.deps.DiskWatch = &fakeMetrics{log: loops}, &fakeMetrics{log: loops}
	e.app.deps.HostRestart, e.app.deps.Housekeeping = &fakeMetrics{log: loops}, &fakeMetrics{log: loops}
	e.app.SetNotify(func(string) error { return errors.New("no socket") })
	e.app.SetHUP(nil)
	e.start()
	defer e.stop()
	if !e.app.Started() {
		t.Fatal("not started")
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(loops.order()) < 4 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if n := len(loops.order()); n != 4 {
		t.Fatalf("%d of 4 optional loops started", n)
	}
}

func TestApp_ListenAddr(t *testing.T) {
	e := newTestEnv(t)
	e.register()
	e.app.deps.ListenAddr = ""
	ctx := context.Background()
	check := func(want string) {
		t.Helper()
		if got, err := e.app.listenAddr(ctx); err != nil || got != want {
			t.Errorf("listenAddr = %q, %v; want %q", got, err, want)
		}
	}
	check("10.77.0.7:18443")
	e.app.deps.DirectMode = true
	check("0.0.0.0:18443")
	e.app.deps.Cfg.Agent.Listen = "::1"
	check("[::1]:18443")
}

func TestReloadLogLevel(t *testing.T) {
	e := newTestEnv(t)
	for _, tc := range []struct {
		env  string
		want slog.Level
	}{{"debug", slog.LevelDebug}, {"warn", slog.LevelWarn}, {"error", slog.LevelError}, {"loud", slog.LevelError}, {"info", slog.LevelInfo}} {
		t.Setenv("SCA_LOG_LEVEL", tc.env)
		e.app.reloadLogLevel()
		if got := e.level.Level(); got != tc.want {
			t.Errorf("%s: level = %v, want %v", tc.env, got, tc.want)
		}
	}
}

func TestNew_Defaults(t *testing.T) {
	a := New(Deps{})
	if a.log == nil || a.deps.Clock == nil || a.deps.IDSource == nil {
		t.Fatal("missing defaults")
	}
	b := make([]byte, 16)
	if _, err := io.ReadFull(a.deps.Rnd, b); err != nil || string(b) == string(make([]byte, 16)) {
		t.Fatalf("default randomness: %x, %v", b, err)
	}
	if _, err := a.Register(context.Background(), register.Input{}); err == nil {
		t.Fatal("registered without a fleet config applier")
	}
}

// ---------------------------------------------------------------------------
// Doctor

func TestDoctor_Failures(t *testing.T) {
	e := newTestEnv(t)
	e.podman.failPing = errors.New("connection refused")
	e.quota.ok, e.quota.why = false, "no prjquota"
	e.app.deps.Identity, e.app.deps.Store = nil, nil
	e.app.deps.Runner = failRunner{}
	e.app.deps.Disk = newHostInfo(config.Config{})
	e.app.deps.Cfg.Features.NestedContainers, e.app.deps.Cfg.Features.ImageBuilds = true, true
	byName := func() map[string]Check {
		out := map[string]Check{}
		for _, c := range e.app.Doctor(context.Background()) {
			out[c.Name] = c
		}
		return out
	}
	got := byName()
	for _, name := range []string{"podman", "state", "identity", "nft", "quota", "disk"} {
		if c := got[name]; c.OK || c.Detail == "" {
			t.Errorf("%s: %+v, want a failure with a reason", name, c)
		}
	}
	// A fresh install has no registration and no tunnel: not a failure.
	for _, name := range []string{"registered", "wireguard"} {
		if c := got[name]; !c.OK || !strings.Contains(c.Detail, "not registered") {
			t.Errorf("%s: %+v", name, c)
		}
	}
	e.app.deps.Store, e.app.deps.Identity, e.app.deps.Disk = e.st, e.ident, nil
	_ = e.st.Close()
	got = byName()
	for _, name := range []string{"state", "identity", "registered", "wireguard"} {
		if c := got[name]; c.OK {
			t.Errorf("%s: %+v, want a failure", name, c)
		}
	}
	if !got["disk"].OK {
		t.Errorf("disk: %+v", got["disk"])
	}
	e.app.deps.DirectMode = true
	if c := byName()["wireguard"]; !c.OK {
		t.Errorf("direct mode: %+v", c)
	}
}

type failRunner struct{}

func (failRunner) Run(context.Context, sys.Cmd) (sys.Result, error) {
	return sys.Result{ExitCode: 127}, nil
}

func TestConfigCheck_ValidMissingAndBrokenYAML(t *testing.T) {
	env := func(string) string { return "" }
	path := filepath.Join(t.TempDir(), "config.yaml")
	if problems, err := ConfigCheck(path, env); err != nil || problems != nil {
		t.Errorf("missing file: %q, %v; want the defaults to be valid", problems, err)
	}
	if _, err := ConfigCheck(t.TempDir(), env); err == nil {
		t.Error("a directory as the config file: no error")
	}
	for content, want := range map[string]int{"agent:\n  api_port: 8443\n": 0, "agent: [\n": 1} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if problems, err := ConfigCheck(path, env); err != nil || len(problems) != want {
			t.Errorf("%q: %q, %v; want %d problems", content, problems, err, want)
		}
	}
	if firstConfigKey("no key here") != "" || findKeyLine("a: 1", "b") != 1 {
		t.Error("a message without a key must point at line 1")
	}
}
