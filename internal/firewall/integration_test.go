// SPDX-License-Identifier: Apache-2.0

//go:build integration

package firewall

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// requireRoot skips the test unless running as root (nft -x and ip
// netns need it).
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
		t.Fatalf("%s %s: %v: %s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

// runOK executes a command and reports whether it succeeded.
func runOK(name string, args ...string) (string, bool) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err == nil
}

// TestNftSyntaxAcceptsRenderedRuleset checks every task-28 golden with
// nft -c: the renderer's output must be accepted by the real nft.
func TestNftSyntaxAcceptsRenderedRuleset(t *testing.T) {
	requireRoot(t)
	requireCmds(t, "nft")
	goldens, err := filepath.Glob(filepath.Join("testdata", "*.golden.nft"))
	if err != nil || len(goldens) == 0 {
		t.Fatalf("no goldens found: %v", err)
	}
	for _, g := range goldens {
		t.Run(filepath.Base(g), func(t *testing.T) {
			data, err := os.ReadFile(g)
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("nft", "-c", "-f", "-")
			cmd.Stdin = strings.NewReader(string(data))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("nft -c rejected %s: %v: %s", g, err, out)
			}
		})
	}
}

// TestApplyRealNft applies a ruleset, verifies it is live, re-applies
// idempotently)Skip, and removes a deployment's chain.
func TestApplyRealNft(t *testing.T) {
	requireRoot(t)
	requireCmds(t, "nft")
	// Clean slate.
	_, _ = runOK("nft", "delete", "table", "inet", "scagent")
	t.Cleanup(func() { _, _ = runOK("nft", "delete", "table", "inet", "scagent") })

	m := Model{
		Mode:        "direct",
		APIPort:     8443,
		SSHPort:     22,
		APIAllowed:  []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		Groups:      []Group{{Name: "default", Members: []Member{{Label: "ok", Prefix: netip.MustParsePrefix("203.0.113.10/32")}}}},
		Deployments: []Deployment{{DeploymentID: "it-1", Bridge: "podman0", Subnets: []netip.Prefix{netip.MustParsePrefix("10.89.1.0/24")}, Ports: []PortRule{{Proto: "tcp", HostPort: 20001, Groups: []string{"default"}}}, EgressAllowed: true}},
	}
	rules, err := Render(m)
	if err != nil {
		t.Fatal(err)
	}
	apply := func() {
		t.Helper()
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = strings.NewReader(string(rules))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft -f: %v: %s", err, out)
		}
	}
	apply()
	list := run(t, "nft", "list", "table", "inet", "scagent")
	if !strings.Contains(list, "chain dep_it_1") {
		t.Fatalf("dep chain missing after apply:\n%s", list)
	}
	// Idempotent re-apply.
	apply()
	// Removing the deployment removes its chain.
	m.Deployments = nil
	rules, err = Render(m)
	if err != nil {
		t.Fatal(err)
	}
	apply()
	list = run(t, "nft", "list", "table", "inet", "scagent")
	if strings.Contains(list, "dep_it_1") {
		t.Fatalf("dep chain still present after removal:\n%s", list)
	}
}

// TestPublishedPortReachableOnlyFromAllowedSource is the key end-to-end
// security test: a real container publishes a port; the ruleset admits
// the connection from a source in the proxy group and drops it from a
// source outside it. Direct mode is used because the test sources are
// plain veth addresses, not WireGuard tunnel peers.
func TestPublishedPortReachableOnlyFromAllowedSource(t *testing.T) {
	requireRoot(t)
	requireCmds(t, "nft", "ip", "nc", "podman")
	_, _ = runOK("nft", "delete", "table", "inet", "scagent")
	t.Cleanup(func() { _, _ = runOK("nft", "delete", "table", "inet", "scagent") })

	suffix := fmt.Sprintf("%d", os.Getpid())
	nsOK, nsNo := "sca-ok-"+suffix, "sca-no-"+suffix
	vOK, vNo := "vok"+suffix[:4], "vno"+suffix[:4]
	ctr := "sca-fw-" + suffix
	hostIP := "10.200.0.1"
	okIP, noIP := "10.200.0.2", "10.200.0.3"

	t.Cleanup(func() {
		_, _ = runOK("podman", "rm", "-f", ctr)
		_, _ = runOK("ip", "link", "del", vOK)
		_, _ = runOK("ip", "link", "del", vNo)
		_, _ = runOK("ip", "netns", "del", nsOK)
		_, _ = runOK("ip", "netns", "del", nsNo)
	})

	// Two network namespaces, one allowed and one not.
	setupNS := func(ns, veth, ip string) {
		run(t, "ip", "netns", "add", ns)
		run(t, "ip", "link", "add", veth, "type", "veth", "peer", "name", veth+"h")
		run(t, "ip", "link", "set", veth+"h", "netns", ns)
		run(t, "ip", "addr", "add", hostIP+"/24", "dev", veth)
		run(t, "ip", "link", "set", veth, "up")
		run(t, "ip", "netns", "exec", ns, "ip", "addr", "add", ip+"/24", "dev", veth+"h")
		run(t, "ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up")
		run(t, "ip", "netns", "exec", ns, "ip", "link", "set", veth+"h", "up")
		run(t, "ip", "netns", "exec", ns, "ip", "route", "add", "default", "via", hostIP)
	}
	setupNS(nsOK, vOK, okIP)
	setupNS(nsNo, vNo, noIP)

	// A real container listening on 8080, published on 20001.
	run(t, "podman", "run", "-d", "--name", ctr, "-p", "20001:8080",
		"docker.io/library/alpine:3.20", "nc", "-l", "-p", "8080")
	// Wait for the container to be running and the port published.
	deadline := time.Now().Add(30 * time.Second)
	for {
		if out, ok := runOK("podman", "inspect", "-f", "{{.State.Running}}", ctr); ok && strings.TrimSpace(out) == "true" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("container did not start")
		}
		time.Sleep(500 * time.Millisecond)
	}

	// The container's network subnet (podman default network).
	netOut := run(t, "podman", "network", "inspect", "podman", "--format", "{{range .Subnets}}{{.Subnet}} {{end}}")
	subnetStr := strings.TrimSpace(strings.Fields(netOut)[0])
	subnet, err := netip.ParsePrefix(subnetStr)
	if err != nil {
		t.Fatalf("bad container subnet %q: %v", subnetStr, err)
	}

	// Direct-mode ruleset: the allowed source is in the group, the
	// disallowed one is not.
	m := Model{
		Mode:       "direct",
		APIPort:    8443,
		SSHPort:    22,
		APIAllowed: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		Groups:     []Group{{Name: "default", Members: []Member{{Label: "ok", Prefix: netip.MustParsePrefix(okIP + "/32")}}}},
		Deployments: []Deployment{{
			DeploymentID:  "it-fw",
			Bridge:        "podman0",
			Subnets:       []netip.Prefix{subnet},
			Ports:         []PortRule{{Proto: "tcp", HostPort: 20001, Groups: []string{"default"}}},
			EgressAllowed: true,
		}},
	}
	rules, err := Render(m)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(string(rules))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft -f: %v: %s", err, out)
	}

	// The host address the namespaces route to.
	hostAddr := hostIP
	// Allowed source: the connection must succeed.
	if out, ok := runOK("ip", "netns", "exec", nsOK, "nc", "-z", "-w", "5", hostAddr, "20001"); !ok {
		t.Fatalf("allowed source could not connect: %s", out)
	}
	// Disallowed source: the connection must time out.
	if out, ok := runOK("ip", "netns", "exec", nsNo, "nc", "-z", "-w", "3", hostAddr, "20001"); ok {
		t.Fatalf("disallowed source connected: %s", out)
	}
}
