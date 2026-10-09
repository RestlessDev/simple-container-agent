// SPDX-License-Identifier: Apache-2.0

package wireguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

const (
	noConflictRoutes = `[{"dst":"default","dev":"eth0","proto":"dhcp"}]`
	noConflictAddrs  = `[{"ifname":"eth0","addr_info":[{"family":"inet","local":"10.0.0.5","prefixlen":24}]}]`
	conflictRoutes   = `[{"dst":"10.77.0.0/24","dev":"eth0","proto":"kernel","scope":"link"},{"dst":"default","dev":"eth0","proto":"dhcp"}]`
	conflictAddrs    = `[{"ifname":"eth0","addr_info":[{"family":"inet","local":"10.77.0.5","prefixlen":24}]}]`
	defaultRoute     = `[{"dst":"default","dev":"eth0","proto":"dhcp"}]`
	eth0Link         = `[{"ifname":"eth0","mtu":1500}]`
)

// fakeResolver is a scriptable Resolver for tests.
type fakeResolver struct {
	mu     sync.Mutex
	calls  int
	byHost map[string][]netip.Addr
	err    error
}

func (f *fakeResolver) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return f.byHost[host], nil
}

func (f *fakeResolver) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeResolver) setErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeResolver) set(host string, addrs ...netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.byHost[host] = addrs
}

func newFakeResolver() *fakeResolver {
	return &fakeResolver{byHost: map[string][]netip.Addr{}}
}

// scriptUp scripts a successful Up for cfg (MTU 1420, fresh link).
func scriptUp(f *sys.FakeRunner, cfg Config) {
	f.On("ip", "-j", "route", "show").Return(sys.Result{Stdout: []byte(noConflictRoutes)}, nil)
	f.On("ip", "-j", "addr", "show").Return(sys.Result{Stdout: []byte(noConflictAddrs)}, nil)
	// The interface is missing for the first check (Up creates it);
	// later checks (Reconfigure) see it as present.
	f.On("ip", "link", "show", cfg.Interface).ReturnOnce(sys.Result{ExitCode: 1}, nil).Return(sys.Result{}, nil)
	f.On("ip", "link", "add", cfg.Interface, "type", "wireguard").Return(sys.Result{}, nil)
	f.On("wg", "setconf", cfg.Interface, "/dev/stdin").Return(sys.Result{}, nil)
	f.On("ip", "address", "add", cfg.Address.String(), "dev", cfg.Interface).Return(sys.Result{}, nil)
	f.On("ip", "link", "set", "mtu", "1420", "dev", cfg.Interface).Return(sys.Result{}, nil)
	f.On("ip", "link", "set", "up", "dev", cfg.Interface).Return(sys.Result{}, nil)
}

func newManager(t *testing.T, f *sys.FakeRunner, clk sys.Clock, res Resolver, cfg Config) (*Manager, *fakeResolver) {
	t.Helper()
	fr, _ := res.(*fakeResolver)
	if fr == nil {
		fr = newFakeResolver()
	}
	return NewManager(f, clk, fr, cfg, slog.New(slog.NewTextHandler(io.Discard, nil))), fr
}

func argvOf(c sys.Cmd) string {
	return strings.Join(append([]string{c.Name}, c.Args...), " ")
}

func stdinOf(t *testing.T, c sys.Cmd) string {
	t.Helper()
	if c.Stdin == nil {
		return ""
	}
	b, err := io.ReadAll(c.Stdin)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func countCalls(f *sys.FakeRunner, name string, argsPrefix ...string) int {
	n := 0
	for _, c := range f.CallsSnapshot() {
		if c.Name != name || len(c.Args) < len(argsPrefix) {
			continue
		}
		match := true
		for i, a := range argsPrefix {
			if c.Args[i] != a {
				match = false
				break
			}
		}
		if match {
			n++
		}
	}
	return n
}

// lastCall returns the most recent recorded call, or the zero Cmd.
func lastCall(f *sys.FakeRunner) sys.Cmd {
	calls := f.CallsSnapshot()
	if len(calls) == 0 {
		return sys.Cmd{}
	}
	return calls[len(calls)-1]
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

func TestUp_CommandSequence(t *testing.T) {
	f := sys.NewFakeRunner()
	cfg := testConfig()
	scriptUp(f, cfg)
	m, _ := newManager(t, f, sys.NewFakeClock(time.Now()), newFakeResolver(), cfg)

	if err := m.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ip -j route show",
		"ip -j addr show",
		"ip link show wg-sca",
		"ip link add wg-sca type wireguard",
		"wg setconf wg-sca /dev/stdin",
		"ip address add 10.77.0.7/32 dev wg-sca",
		"ip link set mtu 1420 dev wg-sca",
		"ip link set up dev wg-sca",
	}
	if len(f.CallsSnapshot()) != len(want) {
		t.Fatalf("got %d calls, want %d:\n%v", len(f.CallsSnapshot()), len(want), f.CallsSnapshot())
	}
	for i, w := range want {
		if got := argvOf(f.CallsSnapshot()[i]); got != w {
			t.Errorf("call %d = %q, want %q", i, got, w)
		}
	}
	// The private key travels on stdin, never in argv.
	key := cfg.PrivateKey.Reveal()
	for _, c := range f.CallsSnapshot() {
		if strings.Contains(argvOf(c), key) {
			t.Fatalf("private key leaked into argv: %q", argvOf(c))
		}
	}
	if got := stdinOf(t, f.CallsSnapshot()[4]); !strings.Contains(got, key) {
		t.Fatalf("setconf stdin missing private key:\n%s", got)
	}
}

func TestUp_KeyNeverInLogs(t *testing.T) {
	f := sys.NewFakeRunner()
	cfg := testConfig()
	scriptUp(f, cfg)
	var buf bytes.Buffer
	m := NewManager(f, sys.NewFakeClock(time.Now()), newFakeResolver(), cfg, slog.New(slog.NewTextHandler(&buf, nil)))
	if err := m.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), cfg.PrivateKey.Reveal()) {
		t.Fatalf("private key leaked into logs:\n%s", buf.String())
	}
}

func TestUp_SetsMTUFromNIC(t *testing.T) {
	f := sys.NewFakeRunner()
	cfg := testConfig()
	cfg.MTU = 0
	scriptUp(f, cfg)
	f.On("ip", "-j", "route", "show", "default").Return(sys.Result{Stdout: []byte(defaultRoute)}, nil)
	f.On("ip", "-j", "link", "show", "dev", "eth0").Return(sys.Result{Stdout: []byte(eth0Link)}, nil)
	m, _ := newManager(t, f, sys.NewFakeClock(time.Now()), newFakeResolver(), cfg)

	if err := m.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if m.MTU() != 1420 {
		t.Fatalf("MTU() = %d, want 1420", m.MTU())
	}
	if countCalls(f, "ip", "link", "set", "mtu", "1420", "dev", "wg-sca") != 1 {
		t.Fatalf("expected ip link set mtu 1420, calls:\n%v", f.CallsSnapshot())
	}
}

func TestUp_ClampsMSSFlagSet(t *testing.T) {
	f := sys.NewFakeRunner()
	cfg := testConfig()
	cfg.ClampMSS = true
	scriptUp(f, cfg)
	m, _ := newManager(t, f, sys.NewFakeClock(time.Now()), newFakeResolver(), cfg)
	if err := m.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !m.ClampMSS() {
		t.Fatal("ClampMSS() = false, want true")
	}
}

func TestUp_OverlayConflictWithLocalRouteRefused(t *testing.T) {
	f := sys.NewFakeRunner()
	cfg := testConfig()
	f.On("ip", "-j", "route", "show").Return(sys.Result{Stdout: []byte(conflictRoutes)}, nil)
	m, _ := newManager(t, f, sys.NewFakeClock(time.Now()), newFakeResolver(), cfg)

	err := m.Up(context.Background())
	if !errors.Is(err, ErrOverlayConflict) {
		t.Fatalf("Up() = %v, want ErrOverlayConflict", err)
	}
	if countCalls(f, "ip", "link", "add") != 0 {
		t.Fatalf("link add executed despite conflict:\n%v", f.CallsSnapshot())
	}
}

func TestUp_OverlayConflictWithLocalInterfaceRefused(t *testing.T) {
	f := sys.NewFakeRunner()
	cfg := testConfig()
	f.On("ip", "-j", "route", "show").Return(sys.Result{Stdout: []byte(noConflictRoutes)}, nil)
	f.On("ip", "-j", "addr", "show").Return(sys.Result{Stdout: []byte(conflictAddrs)}, nil)
	m, _ := newManager(t, f, sys.NewFakeClock(time.Now()), newFakeResolver(), cfg)

	err := m.Up(context.Background())
	if !errors.Is(err, ErrOverlayConflict) {
		t.Fatalf("Up() = %v, want ErrOverlayConflict", err)
	}
	if countCalls(f, "ip", "link", "add") != 0 {
		t.Fatalf("link add executed despite conflict:\n%v", f.CallsSnapshot())
	}
}

func TestUp_DefaultRouteDoesNotCountAsConflict(t *testing.T) {
	f := sys.NewFakeRunner()
	cfg := testConfig()
	scriptUp(f, cfg)
	m, _ := newManager(t, f, sys.NewFakeClock(time.Now()), newFakeResolver(), cfg)
	if err := m.Up(context.Background()); err != nil {
		t.Fatalf("Up() = %v, want nil (default route is not a conflict)", err)
	}
}

func TestUp_Idempotent(t *testing.T) {
	f := sys.NewFakeRunner()
	cfg := testConfig()
	// The exists-rule must be registered first: equal-length prefixes
	// resolve to the first registered rule.
	f.On("ip", "link", "show", cfg.Interface).Return(sys.Result{}, nil)
	scriptUp(f, cfg)
	m, _ := newManager(t, f, sys.NewFakeClock(time.Now()), newFakeResolver(), cfg)

	if err := m.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if countCalls(f, "ip", "link", "add") != 0 {
		t.Fatalf("link add executed though the link exists:\n%v", f.CallsSnapshot())
	}
}

func TestUp_FailureRollsBackLink(t *testing.T) {
	f := sys.NewFakeRunner()
	cfg := testConfig()
	f.On("wg", "setconf", cfg.Interface, "/dev/stdin").Return(sys.Result{}, errors.New("setconf boom"))
	scriptUp(f, cfg)
	f.On("ip", "link", "del", cfg.Interface).Return(sys.Result{}, nil)
	m, _ := newManager(t, f, sys.NewFakeClock(time.Now()), newFakeResolver(), cfg)

	if err := m.Up(context.Background()); err == nil {
		t.Fatal("Up() = nil, want error")
	}
	if countCalls(f, "ip", "link", "del", cfg.Interface) != 1 {
		t.Fatalf("rollback link del not executed:\n%v", f.CallsSnapshot())
	}
}

func TestDown_RemovesInterface(t *testing.T) {
	f := sys.NewFakeRunner()
	cfg := testConfig()
	f.On("ip", "link", "show", cfg.Interface).Return(sys.Result{}, nil)
	f.On("ip", "link", "del", cfg.Interface).Return(sys.Result{}, nil)
	m, _ := newManager(t, f, sys.NewFakeClock(time.Now()), newFakeResolver(), cfg)

	if err := m.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if countCalls(f, "ip", "link", "del", cfg.Interface) != 1 {
		t.Fatalf("link del not executed:\n%v", f.CallsSnapshot())
	}
}

func TestDown_MissingInterfaceIsSuccess(t *testing.T) {
	f := sys.NewFakeRunner()
	cfg := testConfig()
	f.On("ip", "link", "show", cfg.Interface).Return(sys.Result{ExitCode: 1}, nil)
	m, _ := newManager(t, f, sys.NewFakeClock(time.Now()), newFakeResolver(), cfg)
	if err := m.Down(context.Background()); err != nil {
		t.Fatalf("Down() = %v, want nil", err)
	}
	if countCalls(f, "ip", "link", "del") != 0 {
		t.Fatalf("link del executed for a missing interface:\n%v", f.CallsSnapshot())
	}
}

func TestReconfigure_AddsAndRemovesPeersWithoutTeardown(t *testing.T) {
	f := sys.NewFakeRunner()
	cfg := testConfig()
	scriptUp(f, cfg)
	f.On("wg", "syncconf", cfg.Interface, "/dev/stdin").Return(sys.Result{}, nil)
	m, _ := newManager(t, f, sys.NewFakeClock(time.Now()), newFakeResolver(), cfg)
	if err := m.Up(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Drop core-2.
	cfg.Peers = cfg.Peers[:1]
	if err := m.Reconfigure(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if n := countCalls(f, "wg", "syncconf", cfg.Interface, "/dev/stdin"); n != 1 {
		t.Fatalf("syncconf calls = %d, want 1:\n%v", n, f.CallsSnapshot())
	}
	if n := countCalls(f, "ip", "link", "del"); n != 0 {
		t.Fatalf("teardown happened during reconfigure:\n%v", f.CallsSnapshot())
	}
	if n := countCalls(f, "ip", "link", "add"); n != 1 {
		t.Fatalf("link add calls = %d, want 1 (only from Up):\n%v", n, f.CallsSnapshot())
	}
	conf := stdinOf(t, lastCall(f))
	if !strings.Contains(conf, "core-1") && !strings.Contains(conf, "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZjAxMjM0NTY=") {
		t.Fatalf("syncconf missing remaining peer:\n%s", conf)
	}
	if strings.Contains(conf, "YmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZjAxMjM0NTY3ODkw") {
		t.Fatalf("syncconf still contains removed peer:\n%s", conf)
	}
}

func TestEndpoint_IPLiteralNoDNS(t *testing.T) {
	f := sys.NewFakeRunner()
	cfg := testConfig() // core-1 endpoint is an IP literal
	scriptUp(f, cfg)
	fr := newFakeResolver()
	m := NewManager(f, sys.NewFakeClock(time.Now()), fr, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := m.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fr.count() != 0 {
		t.Fatalf("resolver called %d times for IP-literal endpoints", fr.count())
	}
}

func dnsConfig() Config {
	cfg := testConfig()
	cfg.Peers[0].Endpoint = "core.example.com:51820"
	return cfg
}

func TestRun_ReResolvesEvery60Seconds(t *testing.T) {
	f := sys.NewFakeRunner()
	cfg := dnsConfig()
	scriptUp(f, cfg)
	fr := newFakeResolver()
	fr.set("core.example.com", netip.MustParseAddr("198.51.100.10"))
	clk := sys.NewFakeClock(time.Now())
	m := NewManager(f, clk, fr, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := m.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fr.count() != 1 {
		t.Fatalf("resolver calls after Up = %d, want 1", fr.count())
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	clk.BlockUntil(1)

	clk.Advance(59 * time.Second)
	if fr.count() != 1 {
		t.Fatalf("resolver called at 59 s, want none yet (count=%d)", fr.count())
	}
	clk.Advance(1 * time.Second)
	waitFor(t, func() bool { return fr.count() == 2 })
}

func TestRun_ReResolvesAndSyncsOnChange(t *testing.T) {
	f := sys.NewFakeRunner()
	cfg := dnsConfig()
	scriptUp(f, cfg)
	f.On("wg", "syncconf", cfg.Interface, "/dev/stdin").Return(sys.Result{}, nil)
	fr := newFakeResolver()
	fr.set("core.example.com", netip.MustParseAddr("198.51.100.10"))
	clk := sys.NewFakeClock(time.Now())
	m := NewManager(f, clk, fr, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := m.Up(context.Background()); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	clk.BlockUntil(1)

	fr.set("core.example.com", netip.MustParseAddr("203.0.113.9"))
	clk.Advance(60 * time.Second)
	waitFor(t, func() bool { return countCalls(f, "wg", "syncconf", cfg.Interface, "/dev/stdin") == 1 })
	conf := stdinOf(t, lastCall(f))
	if !strings.Contains(conf, "Endpoint = 203.0.113.9:51820") {
		t.Fatalf("syncconf missing new endpoint:\n%s", conf)
	}
}

func TestRun_NoChangeNoSync(t *testing.T) {
	f := sys.NewFakeRunner()
	cfg := dnsConfig()
	scriptUp(f, cfg)
	fr := newFakeResolver()
	fr.set("core.example.com", netip.MustParseAddr("198.51.100.10"))
	clk := sys.NewFakeClock(time.Now())
	m := NewManager(f, clk, fr, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := m.Up(context.Background()); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	clk.BlockUntil(1)

	clk.Advance(60 * time.Second)
	waitFor(t, func() bool { return fr.count() == 2 })
	if n := countCalls(f, "wg", "syncconf"); n != 0 {
		t.Fatalf("syncconf executed without an endpoint change (%d calls):\n%v", n, f.CallsSnapshot())
	}
}

func TestRun_ResolveFailureKeepsOldEndpoint(t *testing.T) {
	f := sys.NewFakeRunner()
	cfg := dnsConfig()
	scriptUp(f, cfg)
	fr := newFakeResolver()
	fr.set("core.example.com", netip.MustParseAddr("198.51.100.10"))
	clk := sys.NewFakeClock(time.Now())
	m := NewManager(f, clk, fr, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := m.Up(context.Background()); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	clk.BlockUntil(1)

	fr.setErr(errors.New("dns down"))
	clk.Advance(60 * time.Second)
	waitFor(t, func() bool { return fr.count() == 2 })
	if n := countCalls(f, "wg", "syncconf"); n != 0 {
		t.Fatalf("syncconf executed after resolve failure (%d calls):\n%v", n, f.CallsSnapshot())
	}
	if n := countCalls(f, "ip", "link", "del"); n != 0 {
		t.Fatalf("teardown after resolve failure:\n%v", f.CallsSnapshot())
	}
}

func dumpFixture(handshake int64) string {
	return "wg-sca\tcHJpdmF0ZS1rZXktZm9yLWR1bXA=\tUHVibGljS2V5T2ZJbnRlcmZhY2U=\t51820\n" +
		"Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZjAxMjM0NTY=\t(none)\t198.51.100.10:51820\t10.77.1.5/32\t" +
		strconv.FormatInt(handshake, 10) + "\t1048576\t2097152\t25\n"
}

func TestStatus_ParsesDump(t *testing.T) {
	f := sys.NewFakeRunner()
	cfg := testConfig()
	scriptUp(f, cfg)
	f.On("wg", "show", cfg.Interface, "dump").Return(sys.Result{Stdout: []byte(dumpFixture(1750000000))}, nil)
	m, _ := newManager(t, f, sys.NewFakeClock(time.Now()), newFakeResolver(), cfg)
	if err := m.Up(context.Background()); err != nil {
		t.Fatal(err)
	}

	st, err := m.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Interface != "wg-sca" {
		t.Errorf("Interface = %q, want wg-sca", st.Interface)
	}
	if st.TunnelIP != netip.MustParseAddr("10.77.0.7") {
		t.Errorf("TunnelIP = %v, want 10.77.0.7", st.TunnelIP)
	}
	if st.ListenPort != 51820 {
		t.Errorf("ListenPort = %d, want 51820", st.ListenPort)
	}
	if st.MTU != 1420 {
		t.Errorf("MTU = %d, want 1420", st.MTU)
	}
	if len(st.Peers) != 1 {
		t.Fatalf("Peers = %d, want 1", len(st.Peers))
	}
	p := st.Peers[0]
	if p.PublicKey != "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZjAxMjM0NTY=" {
		t.Errorf("PublicKey = %q", p.PublicKey)
	}
	if p.Endpoint != "198.51.100.10:51820" {
		t.Errorf("Endpoint = %q", p.Endpoint)
	}
	if p.RxBytes != 1048576 || p.TxBytes != 2097152 {
		t.Errorf("Rx/Tx = %d/%d, want 1048576/2097152", p.RxBytes, p.TxBytes)
	}
	if want := time.Unix(1750000000, 0); !p.LastHandshake.Equal(want) {
		t.Errorf("LastHandshake = %v, want %v", p.LastHandshake, want)
	}
}

func TestStatus_PerPeerNamePublicKeyTunnelIPAPIFromConfig(t *testing.T) {
	f := sys.NewFakeRunner()
	cfg := testConfig()
	scriptUp(f, cfg)
	f.On("wg", "show", cfg.Interface, "dump").Return(sys.Result{Stdout: []byte(dumpFixture(0))}, nil)
	m, _ := newManager(t, f, sys.NewFakeClock(time.Now()), newFakeResolver(), cfg)
	if err := m.Up(context.Background()); err != nil {
		t.Fatal(err)
	}

	st, err := m.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	p := st.Peers[0]
	if p.Name != "core-1" {
		t.Errorf("Name = %q, want core-1", p.Name)
	}
	if p.TunnelIP != netip.MustParseAddr("10.77.1.5") {
		t.Errorf("TunnelIP = %v, want 10.77.1.5", p.TunnelIP)
	}
	if !p.API {
		t.Error("API = false, want true")
	}
}

func TestStatus_NeverHandshookIsZeroTime(t *testing.T) {
	f := sys.NewFakeRunner()
	cfg := testConfig()
	scriptUp(f, cfg)
	f.On("wg", "show", cfg.Interface, "dump").Return(sys.Result{Stdout: []byte(dumpFixture(0))}, nil)
	m, _ := newManager(t, f, sys.NewFakeClock(time.Now()), newFakeResolver(), cfg)
	if err := m.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	st, err := m.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Peers[0].LastHandshake.IsZero() {
		t.Fatalf("LastHandshake = %v, want zero", st.Peers[0].LastHandshake)
	}
}

func TestStatus_HealthyWithin180Seconds(t *testing.T) {
	now := time.Date(2026, 9, 20, 15, 6, 58, 0, time.UTC)
	recent := Status{Peers: []PeerStatus{{LastHandshake: now.Add(-100 * time.Second)}}}
	if !recent.Healthy(now) {
		t.Fatal("Healthy() = false for a 100 s old handshake, want true")
	}
	stale := Status{Peers: []PeerStatus{{LastHandshake: now.Add(-200 * time.Second)}}}
	if stale.Healthy(now) {
		t.Fatal("Healthy() = true for a 200 s old handshake, want false")
	}
	never := Status{Peers: []PeerStatus{{}}}
	if never.Healthy(now) {
		t.Fatal("Healthy() = true with no handshake, want false")
	}
}

func TestStatus_JSONShapeMatchesGuide63Golden(t *testing.T) {
	f := sys.NewFakeRunner()
	cfg := testConfig()
	scriptUp(f, cfg)
	hs := time.Date(2026, 9, 20, 15, 3, 58, 0, time.UTC)
	f.On("wg", "show", cfg.Interface, "dump").Return(sys.Result{Stdout: []byte(dumpFixture(hs.Unix()))}, nil)
	m, _ := newManager(t, f, sys.NewFakeClock(time.Now()), newFakeResolver(), cfg)
	if err := m.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	st, err := m.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	api := apitypes.WireGuardStatus{
		Interface:  st.Interface,
		TunnelIP:   st.TunnelIP.String(),
		MTU:        st.MTU,
		ListenPort: st.ListenPort,
	}
	for _, p := range st.Peers {
		ps := apitypes.WGPeerStatus{
			Name:      p.Name,
			PublicKey: p.PublicKey,
			TunnelIP:  p.TunnelIP.String(),
			API:       p.API,
			Endpoint:  p.Endpoint,
			RxBytes:   p.RxBytes,
			TxBytes:   p.TxBytes,
		}
		if !p.LastHandshake.IsZero() {
			t := p.LastHandshake
			ps.LastHandshake = &t
		}
		api.Peers = append(api.Peers, ps)
	}
	got, err := json.MarshalIndent(api, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	testutil.Golden(t, "statusapi", append(got, '\n'))
}
