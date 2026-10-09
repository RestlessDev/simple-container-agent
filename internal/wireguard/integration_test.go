// SPDX-License-Identifier: Apache-2.0

//go:build integration

package wireguard

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/secret"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

// requireRoot skips the test unless running as root (ip netns and
// wireguard interfaces need it).
func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
}

// requireCmds skips the test unless every named command exists.
func requireCmds(t *testing.T, names ...string) {
	t.Helper()
	for _, n := range names {
		if _, err := exec.LookPath(n); err != nil {
			t.Skipf("%s not installed", n)
		}
	}
}

// run executes a command and fails the test on error.
func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}

// runStdin runs a command with stdin fed from a string (wg pubkey reads
// the private key from stdin).
func runStdin(t *testing.T, stdin, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}

// TestTunnelBetweenNamespaces brings up a WireGuard tunnel between two
// network namespaces (agent and core) with the real wg/ip binaries and
// asserts ping across the tunnel plus a non-zero handshake time. This
// is the VM integration test of guide 6.4 (MTU) and 6.1 (tunnel up).
func TestTunnelBetweenNamespaces(t *testing.T) {
	requireRoot(t)
	requireCmds(t, "ip", "wg", "ping")

	agentNS := "sca-wg-agent"
	coreNS := "sca-wg-core"
	run(t, "ip", "netns", "add", agentNS)
	run(t, "ip", "netns", "add", coreNS)
	t.Cleanup(func() {
		_ = exec.Command("ip", "netns", "del", agentNS).Run()
		_ = exec.Command("ip", "netns", "del", coreNS).Run()
	})

	// WireGuard keys (test-only, generated with wg genkey; wg pubkey
	// reads the private key from stdin).
	agentPriv := strings.TrimSpace(run(t, "wg", "genkey"))
	corePriv := strings.TrimSpace(run(t, "wg", "genkey"))
	agentPub := strings.TrimSpace(runStdin(t, agentPriv, "wg", "pubkey"))
	corePub := strings.TrimSpace(runStdin(t, corePriv, "wg", "pubkey"))

	// Underlay: a veth pair joins the two namespaces so handshake
	// packets have an explicit path (the overlay /32s themselves are
	// unroutable between isolated netns). Underlay addresses:
	//   agentNS 10.99.0.1/30  coreNS 10.99.0.2/30
	run(t, "ip", "link", "add", "veth-a", "type", "veth", "peer", "name", "veth-c")
	run(t, "ip", "link", "set", "veth-a", "netns", agentNS)
	run(t, "ip", "link", "set", "veth-c", "netns", coreNS)
	run(t, "ip", "netns", "exec", agentNS, "ip", "link", "set", "veth-a", "up")
	run(t, "ip", "netns", "exec", coreNS, "ip", "link", "set", "veth-c", "up")
	run(t, "ip", "netns", "exec", agentNS, "ip", "address", "add", "10.99.0.1/30", "dev", "veth-a")
	run(t, "ip", "netns", "exec", coreNS, "ip", "address", "add", "10.99.0.2/30", "dev", "veth-c")

	// The agent manager runs in the agent namespace; the core side is a
	// plain wg interface configured with wg setconf inside coreNS.
	// Both sides endpoint at each other's underlay address.
	agentCfg := Config{
		Interface:  "wg-sca",
		PrivateKey: secret.String(agentPriv),
		Address:    netip.MustParsePrefix("10.77.0.7/32"),
		Overlay:    netip.MustParsePrefix("10.77.0.0/16"),
		ListenPort: 51820,
		MTU:        1420,
		Peers: []PeerConfig{{
			Name:      "core",
			PublicKey: corePub,
			TunnelIP:  netip.MustParseAddr("10.77.0.1"),
			Endpoint:  "10.99.0.2:51820",
			Keepalive: 25 * time.Second,
		}},
	}

	// Core side: interface + address + peer, inside coreNS.
	coreConf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nListenPort = 51820\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.77.0.7/32\nEndpoint = 10.99.0.1:51820\nPersistentKeepalive = 25\n", corePriv, agentPub)
	run(t, "ip", "netns", "exec", coreNS, "ip", "link", "add", "wg0", "type", "wireguard")
	run(t, "ip", "netns", "exec", coreNS, "ip", "address", "add", "10.77.0.1/32", "dev", "wg0")
	run(t, "ip", "netns", "exec", coreNS, "ip", "link", "set", "mtu", "1420", "dev", "wg0")
	run(t, "ip", "netns", "exec", coreNS, "ip", "link", "set", "up", "dev", "wg0")
	// wg setconf reads the config from /dev/stdin; ip netns exec forwards
	// the process's stdin, so feed the config the same way the manager
	// does (no shell quoting, so real newlines survive).
	cmd := exec.Command("ip", "netns", "exec", coreNS, "wg", "setconf", "wg0", "/dev/stdin")
	cmd.Stdin = strings.NewReader(coreConf)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("wg setconf: %v\n%s", err, out)
	}

	// Agent side: the Manager, with its runner namespaced via ip netns exec.
	runner := &nsRunner{ns: agentNS}
	m := NewManager(runner, sys.RealClock{}, &realResolver{}, agentCfg, nil)
	if err := m.Up(context.Background()); err != nil {
		t.Fatalf("Up: %v", err)
	}
	t.Cleanup(func() { _ = m.Down(context.Background()) })

	// The underlying manager does not install peer /32 routes (production
	// gets them from the control plane); add them here as the wiring
	// under test would.
	run(t, "ip", "netns", "exec", coreNS, "ip", "route", "add", "10.77.0.7/32", "dev", "wg0")
	run(t, "ip", "netns", "exec", agentNS, "ip", "route", "add", "10.77.0.1/32", "dev", "wg-sca")

	// Ping across the tunnel with the MTU-verified payload (guide 6.4:
	// ping -M do -s <mtu-28>).
	run(t, "ip", "netns", "exec", agentNS, "ping", "-c", "1", "-W", "5", "-M", "do", "-s", "1392", "10.77.0.1")

	// A handshake must have happened: wait for it and assert non-zero.
	deadline := time.Now().Add(10 * time.Second)
	var st Status
	for time.Now().Before(deadline) {
		var err error
		st, err = m.Status(context.Background())
		if err == nil && len(st.Peers) > 0 && !st.Peers[0].LastHandshake.IsZero() {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if len(st.Peers) == 0 || st.Peers[0].LastHandshake.IsZero() {
		t.Fatal("no handshake observed across the tunnel")
	}
	if !st.Healthy(time.Now()) {
		t.Fatal("Status.Healthy() = false after a live handshake")
	}
}

// nsRunner runs every command inside a network namespace.
type nsRunner struct{ ns string }

func (r *nsRunner) Run(ctx context.Context, c sys.Cmd) (sys.Result, error) {
	args := append([]string{"netns", "exec", r.ns, c.Name}, c.Args...)
	cmd := exec.CommandContext(ctx, "ip", args...)
	if c.Stdin != nil {
		cmd.Stdin = c.Stdin
	}
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	res := sys.Result{Stdout: []byte(stdout.String()), Stderr: []byte(stderr.String())}
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			res.ExitCode = ee.ExitCode()
			return res, nil
		}
		return res, err
	}
	return res, nil
}

// realResolver resolves with the system resolver.
type realResolver struct{}

func (realResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}
