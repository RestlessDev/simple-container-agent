// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"bytes"
	"flag"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var update = flag.Bool("fw-update", false, "update firewall golden files")

// golden compares Render output against testdata/<name>.golden.nft, or
// writes it when -update is given. Golden files must be human-reviewed:
// a bad ruleset that merely matches the golden is still bad.
func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name+".golden.nft")
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v (run with -update)", path, err)
	}
	if !bytes.Equal(want, got) {
		t.Fatalf("golden mismatch for %s\n--- want ---\n%s\n--- got ---\n%s", name, want, got)
	}
}

func baseModel() Model {
	return Model{
		Mode:            "wireguard",
		TunnelInterface: "wg-sca",
		APIPort:         8443,
		SSHPort:         22,
		WGPort:          51820,
		APIAllowed:      []netip.Prefix{netip.MustParsePrefix("10.77.1.5/32")},
		SSHAllowed:      []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
	}
}

func dep(id string, ports ...PortRule) Deployment {
	return Deployment{
		DeploymentID:  id,
		Bridge:        "br-" + id,
		Subnets:       []netip.Prefix{netip.MustParsePrefix("10.89.1.0/24")},
		Ports:         ports,
		EgressAllowed: true,
	}
}

func grp(name string, members ...Member) Group {
	return Group{Name: name, Members: members}
}

func peer(name, ip string) Member {
	return Member{Label: name, Prefix: netip.MustParsePrefix(ip + "/32")}
}

func TestRender_EmptyModel(t *testing.T) {
	out, err := Render(baseModel())
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "empty", out)
}

func TestRender_BaseInputRules(t *testing.T) {
	m := baseModel()
	m.Groups = []Group{grp("default", peer("core-1", "10.77.1.5"), peer("core-2", "10.77.1.6"))}
	out, err := Render(m)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "base-input", out)
}

func TestRender_OneDeploymentOnePort(t *testing.T) {
	m := baseModel()
	m.Groups = []Group{grp("default", peer("core-1", "10.77.1.5"))}
	m.Deployments = []Deployment{dep("dep-1", PortRule{Proto: "tcp", HostPort: 20001, Groups: []string{"default"}})}
	out, err := Render(m)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "one-deployment-one-port", out)
}

func TestRender_SameGroupSetUsedForTCPAndUDPPorts(t *testing.T) {
	m := baseModel()
	m.Groups = []Group{grp("default", peer("core-1", "10.77.1.5"))}
	m.Deployments = []Deployment{dep("dep-1",
		PortRule{Proto: "tcp", HostPort: 20001, Groups: []string{"default"}},
		PortRule{Proto: "udp", HostPort: 20002, Groups: []string{"default"}},
	)}
	out, err := Render(m)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "same-group-tcp-udp", out)
}

func TestRender_PortWithTwoGroupsIsUnion(t *testing.T) {
	m := baseModel()
	m.Groups = []Group{
		grp("default", peer("core-1", "10.77.1.5")),
		grp("eu-edge", peer("edge-eu-1", "10.77.2.5")),
	}
	m.Deployments = []Deployment{dep("dep-1", PortRule{Proto: "tcp", HostPort: 20001, Groups: []string{"default", "eu-edge"}})}
	out, err := Render(m)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "port-two-groups-union", out)
}

func TestRender_APIPortOnlyFromApiTruePeersInWireguardMode(t *testing.T) {
	m := baseModel()
	m.Groups = []Group{grp("default", peer("core-1", "10.77.1.5"), peer("core-2", "10.77.1.6"))}
	out, err := Render(m)
	if err != nil {
		t.Fatal(err)
	}
	// The API rule must be scoped to the tunnel interface and the api_4
	// set (peers with api:true), not to the full group set.
	if !strings.Contains(string(out), `iifname "wg-sca" tcp dport 8443 ip saddr @api_4 accept`) {
		t.Fatalf("missing tunnel-scoped API rule:\n%s", out)
	}
	if strings.Contains(string(out), `tcp dport 8443 ip saddr @grp_default_4 accept`) {
		t.Fatalf("API rule must not use the group set:\n%s", out)
	}
	golden(t, "api-wireguard", out)
}

func TestRender_DirectModeAPIFromAPISourcesAnyInterface(t *testing.T) {
	m := baseModel()
	m.Mode = "direct"
	m.APIAllowed = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	m.Groups = []Group{grp("default", Member{Label: "203.0.113.10", Prefix: netip.MustParsePrefix("203.0.113.10/32")})}
	out, err := Render(m)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "tcp dport 8443 ip saddr @api_4 accept") {
		t.Fatalf("missing any-interface API rule:\n%s", out)
	}
	if strings.Contains(string(out), `iifname "wg-sca"`) {
		t.Fatalf("direct mode must not reference the tunnel interface:\n%s", out)
	}
	golden(t, "api-direct", out)
}

func TestRender_DefaultPortRange20000To39999Accepted(t *testing.T) {
	m := baseModel()
	m.Groups = []Group{grp("default", peer("core-1", "10.77.1.5"))}
	m.Deployments = []Deployment{dep("dep-1",
		PortRule{Proto: "tcp", HostPort: 20000, Groups: []string{"default"}},
		PortRule{Proto: "tcp", HostPort: 39999, Groups: []string{"default"}},
	)}
	out, err := Render(m)
	if err != nil {
		t.Fatal(err)
	}
	for _, port := range []int{20000, 39999} {
		if !strings.Contains(string(out), "meta l4proto tcp ct original proto-dst "+strconv.Itoa(port)+" accept") {
			t.Fatalf("port %d not rendered:\n%s", port, out)
		}
	}
	golden(t, "port-range", out)
}

func TestRender_MultipleDeploymentsIsolated(t *testing.T) {
	m := baseModel()
	m.Groups = []Group{grp("default", peer("core-1", "10.77.1.5"))}
	m.Deployments = []Deployment{
		dep("dep-1", PortRule{Proto: "tcp", HostPort: 20001, Groups: []string{"default"}}),
		dep("dep-2", PortRule{Proto: "tcp", HostPort: 20002, Groups: []string{"default"}}),
	}
	out, err := Render(m)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "multiple-deployments", out)
}

func TestRender_ContainerCannotReachHostInput(t *testing.T) {
	m := baseModel()
	m.Groups = []Group{grp("default", peer("core-1", "10.77.1.5"))}
	m.Deployments = []Deployment{dep("dep-1", PortRule{Proto: "tcp", HostPort: 20001, Groups: []string{"default"}})}
	out, err := Render(m)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `iifname "br-dep-1" udp dport 53 accept`) {
		t.Fatalf("missing bridge DNS rule:\n%s", out)
	}
	if !strings.Contains(string(out), `iifname "br-dep-1" counter drop`) {
		t.Fatalf("missing bridge drop rule:\n%s", out)
	}
	golden(t, "container-host-input", out)
}

func TestRender_EgressAllowedVsBlocked(t *testing.T) {
	m := baseModel()
	m.Groups = []Group{grp("default", peer("core-1", "10.77.1.5"))}
	allowed := dep("dep-1", PortRule{Proto: "tcp", HostPort: 20001, Groups: []string{"default"}})
	blocked := dep("dep-2", PortRule{Proto: "tcp", HostPort: 20002, Groups: []string{"default"}})
	blocked.EgressAllowed = false
	m.Deployments = []Deployment{allowed, blocked}
	out, err := Render(m)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "ip saddr 10.89.1.0/24 accept") {
		t.Fatalf("egress-allowed deployment must accept internet:\n%s", out)
	}
	if strings.Count(string(out), "ip saddr 10.89.1.0/24 accept") != 1 {
		t.Fatalf("egress-blocked deployment must not accept internet:\n%s", out)
	}
	golden(t, "egress-allowed-blocked", out)
}

func TestRender_ProxyGroupSetElementsSortedAndDeduped(t *testing.T) {
	m := baseModel()
	m.Groups = []Group{grp("default",
		peer("core-2", "10.77.1.6"),
		peer("core-1", "10.77.1.5"),
		peer("core-1", "10.77.1.5"), // duplicate
	)}
	out, err := Render(m)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "elements = { 10.77.1.5, 10.77.1.6 }") {
		t.Fatalf("group set not sorted and deduped:\n%s", out)
	}
	golden(t, "group-sorted-deduped", out)
}

func TestRender_EmptyGroupSetOmitted(t *testing.T) {
	m := baseModel()
	m.Groups = []Group{grp("empty")}
	m.Deployments = []Deployment{dep("dep-1", PortRule{Proto: "tcp", HostPort: 20001, Groups: []string{"empty"}})}
	out, err := Render(m)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "elements = { }") {
		t.Fatalf("nft refuses empty elements; must omit the line:\n%s", out)
	}
	if !strings.Contains(string(out), "set grp_empty_4 { type ipv4_addr; flags interval; }") {
		t.Fatalf("empty group set must be declared without elements:\n%s", out)
	}
	golden(t, "empty-group", out)
}

func TestRender_UnknownGroupNameOnPortAllowsNothing(t *testing.T) {
	m := baseModel()
	m.Groups = []Group{grp("default", peer("core-1", "10.77.1.5"))}
	m.Deployments = []Deployment{dep("dep-1", PortRule{Proto: "tcp", HostPort: 20001, Groups: []string{"nope"}})}
	out, err := Render(m)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "ct original proto-dst 20001") {
		t.Fatalf("port referencing an unknown group must render no rule:\n%s", out)
	}
	golden(t, "unknown-group", out)
}

func TestRender_IPv6PrefixesGoInSeparateSets(t *testing.T) {
	m := baseModel()
	m.Groups = []Group{grp("default",
		peer("core-1", "10.77.1.5"),
		Member{Label: "core-6", Prefix: netip.MustParsePrefix("fd00:77::5/128")},
	)}
	m.Deployments = []Deployment{dep("dep-1", PortRule{Proto: "tcp", HostPort: 20001, Groups: []string{"default"}})}
	out, err := Render(m)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "set grp_default_4 { type ipv4_addr; flags interval; elements = { 10.77.1.5 } }") {
		t.Fatalf("v4 set wrong:\n%s", out)
	}
	if !strings.Contains(string(out), "set grp_default_6 { type ipv6_addr; flags interval; elements = { fd00:77::5 } }") {
		t.Fatalf("v6 set wrong:\n%s", out)
	}
	golden(t, "ipv6-separate-sets", out)
}

func TestRender_DeterministicOrder(t *testing.T) {
	m := baseModel()
	m.Groups = []Group{
		grp("default", peer("core-1", "10.77.1.5")),
		grp("eu-edge", peer("edge-eu-1", "10.77.2.5")),
	}
	m.Deployments = []Deployment{
		dep("dep-2", PortRule{Proto: "tcp", HostPort: 20002, Groups: []string{"default"}}),
		dep("dep-1", PortRule{Proto: "tcp", HostPort: 20001, Groups: []string{"default", "eu-edge"}}),
	}
	first, err := Render(m)
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 50; i++ {
		shuffled := m
		shuffled.Deployments = append([]Deployment(nil), m.Deployments...)
		shuffled.Groups = append([]Group(nil), m.Groups...)
		rng.Shuffle(len(shuffled.Deployments), func(i, j int) {
			shuffled.Deployments[i], shuffled.Deployments[j] = shuffled.Deployments[j], shuffled.Deployments[i]
		})
		rng.Shuffle(len(shuffled.Groups), func(i, j int) {
			shuffled.Groups[i], shuffled.Groups[j] = shuffled.Groups[j], shuffled.Groups[i]
		})
		out, err := Render(shuffled)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first, out) {
			t.Fatalf("iteration %d: output differs under input shuffle", i)
		}
	}
}

func TestRender_RejectsInvalidInput(t *testing.T) {
	bad := []Model{
		{Mode: "banana"},
		{Mode: "wireguard", TunnelInterface: "bad iface"},
		{Mode: "wireguard", TunnelInterface: "wg-sca", APIPort: 70000},
		{Mode: "wireguard", TunnelInterface: "wg-sca", SSHPort: -1},
		{Mode: "wireguard", TunnelInterface: "wg-sca", APIAllowed: []netip.Prefix{netip.Prefix{}}},
		{Mode: "wireguard", TunnelInterface: "wg-sca", Deployments: []Deployment{{DeploymentID: "bad name"}}},
		{Mode: "wireguard", TunnelInterface: "wg-sca", Deployments: []Deployment{{DeploymentID: "d", Bridge: "bad/iface"}}},
		{Mode: "wireguard", TunnelInterface: "wg-sca", Deployments: []Deployment{{DeploymentID: "d", Bridge: "br", Ports: []PortRule{{Proto: "icmp", HostPort: 20001}}}}},
		{Mode: "wireguard", TunnelInterface: "wg-sca", Deployments: []Deployment{{DeploymentID: "d", Bridge: "br", Ports: []PortRule{{Proto: "tcp", HostPort: 0}}}}},
		{Mode: "wireguard", TunnelInterface: "wg-sca", Groups: []Group{{Name: "bad group"}}},
	}
	for i, m := range bad {
		out, err := Render(m)
		if err == nil {
			t.Errorf("case %d: Render(%+v) succeeded, want error", i, m)
		}
		if out != nil {
			t.Errorf("case %d: Render returned partial output on error", i)
		}
	}
}

func TestRender_NamesQuoted(t *testing.T) {
	m := baseModel()
	m.Groups = []Group{grp("default", peer("core-1", "10.77.1.5"))}
	m.Deployments = []Deployment{dep("dep-1", PortRule{Proto: "tcp", HostPort: 20001, Groups: []string{"default"}})}
	out, err := Render(m)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`iifname "wg-sca"`,
		`iifname "br-dep-1"`,
		"# dep dep-1",
	} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
}
