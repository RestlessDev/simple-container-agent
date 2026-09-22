// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/config"
	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

const testCompose = `
services:
  web:
    image: nginx
`

// newTestApplier wires an Applier with a fake Podman, a fresh state
// storeaine, a FakeRunner and a FakeGroupSource.
func newTestApplier(t *testing.T, fn FleetNetwork) (*Applier, *podman.Fake, *sys.FakeRunner, *state.Store) {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st := testutil.TempStoreClock(t, clk)
	fake := podman.NewFake(clk)
	run := sys.NewFakeRunner()
	cfg := config.Default()
	cfg.Agent.ConfigDir = t.TempDir()
	a := &Applier{
		Run:    run,
		Store:  st,
		Podman: fake,
		Cfg:    cfg,
		Groups: NewFakeGroupSource(fn),
	}
	return a, fake, run, st
}

func defaultFleet() FleetNetwork {
	return FleetNetwork{
		Mode:       "wireguard",
		Groups:     []Group{{Name: "default", Members: []Member{{Label: "core-1", Prefix: netip.MustParsePrefix("10.77.1.5/32")}}}},
		APIAllowed: []netip.Prefix{netip.MustParsePrefix("10.77.1.5/32")},
	}
}

// createDep writes a deployment row with the given compose and egress.
func createDep(t *testing.T, st *state.Store, id, compose, egress string) {
	t.Helper()
	req := apitypes.DeploymentRequest{DeploymentID: id, Compose: compose}
	if egress != "" {
		req.Network = &apitypes.NetworkSettings{Egress: egress}
	}
	specJSON, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateDeployment(context.Background(), state.Deployment{
		ID: id, State: "running", Desired: "running", SpecJSON: specJSON, SpecHash: "h", IDMapIndex: -1,
	}); err != nil {
		t.Fatal(err)
	}
}

// addNetwork creates the deployment's default network in the fake.
func addNetwork(t *testing.T, fake *podman.Fake, depID, subnet string) {
	t.Helper()
	if _, err := fake.CreateNetwork(context.Background(), podman.NetworkSpec{Name: "scagent-" + depID + "-default", Subnet: subnet}); err != nil {
		t.Fatal(err)
	}
}

func addPort(t *testing.T, st *state.Store, depID string, hostPort int, groups []byte) {
	t.Helper()
	if err := st.UpsertPort(context.Background(), state.PortRow{
		DeploymentID: depID, Service: "web", ContainerPort: hostPort, Protocol: "tcp",
		HostPort: hostPort, Kind: "tcp", GroupsJSON: groups,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestBuildModel_FromDeployments(t *testing.T) {
	a, fake, _, st := newTestApplier(t, defaultFleet())
	createDep(t, st, "dep-1", testCompose, "")
	addNetwork(t, fake, "dep-1", "10.89.1.0/24")
	addPort(t, st, "dep-1", 20001, []byte(`["default"]`))

	m, err := a.BuildModel(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if m.Mode != "wireguard" || m.TunnelInterface != "wg-sca" {
		t.Fatalf("mode/iface = %q/%q", m.Mode, m.TunnelInterface)
	}
	if len(m.Deployments) != 1 {
		t.Fatalf("deployments = %d, want 1", len(m.Deployments))
	}
	d := m.Deployments[0]
	if d.DeploymentID != "dep-1" || d.Bridge == "" {
		t.Fatalf("deployment = %+v, want dep-1 with a bridge", d)
	}
	if len(d.Subnets) != 1 || d.Subnets[0] != netip.MustParsePrefix("10.89.1.0/24") {
		t.Fatalf("subnets = %v, want [10.89.1.0/24]", d.Subnets)
	}
	if len(d.Ports) != 1 || d.Ports[0].HostPort != 20001 || d.Ports[0].Proto != "tcp" {
		t.Fatalf("ports = %+v, want one tcp/20001", d.Ports)
	}
	if !d.EgressAllowed {
		t.Fatal("egress must default to allowed")
	}
}

func TestBuildModel_MissingBridgeNameFallsBackToSubnetMatching(t *testing.T) {
	a, fake, _, st := newTestApplier(t, defaultFleet())
	createDep(t, st, "dep-1", testCompose, "")
	addNetwork(t, fake, "dep-1", "10.89.1.0/24")
	addPort(t, st, "dep-1", 20001, []byte(`["default"]`))
	// A network whose bridge interface is unknown.
	a.Podman = noBridgePodman{a.Podman}

	m, err := a.BuildModel(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if m.Deployments[0].Bridge != "" {
		t.Fatalf("bridge = %q, want empty", m.Deployments[0].Bridge)
	}
	out, err := Render(m)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), `iifname ""`) {
		t.Fatalf("empty bridge must not render an iifname rule:\n%s", out)
	}
	if !strings.Contains(string(out), "ip daddr 10.89.1.0/24 jump dep_dep_1") {
		t.Fatalf("subnet-matching jump missing:\n%s", out)
	}
}

func TestBuildModel_StoppedDeploymentKeepsRulesButPortsClosed(t *testing.T) {
	a, fake, _, st := newTestApplier(t, defaultFleet())
	createDep(t, st, "dep-1", testCompose, "")
	addNetwork(t, fake, "dep-1", "10.89.1.0/24")
	addPort(t, st, "dep-1", 20001, []byte(`["default"]`))
	if err := st.UpdateDeployment(context.Background(), "dep-1", func(d *state.Deployment) {
		d.State = "stopped"
	}); err != nil {
		t.Fatal(err)
	}
	m, err := a.BuildModel(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Deployments) != 1 || len(m.Deployments[0].Ports) != 1 {
		t.Fatalf("stopped deployment must keep its rules and ports: %+v", m.Deployments)
	}
}

func TestBuildModel_GroupsFromSource(t *testing.T) {
	fn := defaultFleet()
	fn.Groups = []Group{
		{Name: "default", Members: []Member{{Label: "core-1", Prefix: netip.MustParsePrefix("10.77.1.5/32")}}},
		{Name: "eu-edge", Members: []Member{{Label: "edge-eu-1", Prefix: netip.MustParsePrefix("10.77.2.5/32")}}},
	}
	a, _, _, _ := newTestApplier(t, fn)
	m, err := a.BuildModel(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Groups) != 2 || m.Groups[0].Name != "default" || m.Groups[1].Name != "eu-edge" {
		t.Fatalf("groups = %+v, want the source's groups", m.Groups)
	}
}

func TestBuildModel_PortWithoutGroupsDefaultsToDefaultGroup(t *testing.T) {
	a, fake, _, st := newTestApplier(t, defaultFleet())
	createDep(t, st, "dep-1", testCompose, "")
	addNetwork(t, fake, "dep-1", "10.89.1.0/24")
	addPort(t, st, "dep-1", 20001, nil)

	m, err := a.BuildModel(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := m.Deployments[0].Ports[0].Groups
	if len(got) != 1 || got[0] != "default" {
		t.Fatalf("groups = %v, want [default]", got)
	}
}

func TestBuildModel_APIAllowedOnlyFromApiTruePeersInWireguardMode(t *testing.T) {
	fn := defaultFleet()
	fn.APIAllowed = []netip.Prefix{netip.MustParsePrefix("10.77.1.5/32")}
	a, _, _, _ := newTestApplier(t, fn)
	m, err := a.BuildModel(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(m.APIAllowed) != 1 || m.APIAllowed[0] != netip.MustParsePrefix("10.77.1.5/32") {
		t.Fatalf("APIAllowed = %v, want the api:true peer", m.APIAllowed)
	}
}

func TestBuildModel_APIAllowedFromAPISourcesInDirectMode(t *testing.T) {
	fn := defaultFleet()
	fn.Mode = "direct"
	fn.APIAllowed = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	a, _, _, _ := newTestApplier(t, fn)
	m, err := a.BuildModel(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if m.Mode != "direct" || len(m.APIAllowed) != 1 || m.APIAllowed[0] != netip.MustParsePrefix("203.0.113.0/24") {
		t.Fatalf("mode/APIAllowed = %q/%v", m.Mode, m.APIAllowed)
	}
}

func TestBuildModel_UsesWgScaInterfaceName(t *testing.T) {
	a, _, _, _ := newTestApplier(t, defaultFleet())
	a.Cfg.Wireguard.Interface = "wg-sca"
	m, err := a.BuildModel(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if m.TunnelInterface != "wg-sca" {
		t.Fatalf("TunnelInterface = %q, want wg-sca", m.TunnelInterface)
	}
}

func TestBuildModel_PortsFromDeploymentUseHostPortsInDefaultRange20000To39999(t *testing.T) {
	a, fake, _, st := newTestApplier(t, defaultFleet())
	createDep(t, st, "dep-1", testCompose, "")
	addNetwork(t, fake, "dep-1", "10.89.1.0/24")
	addPort(t, st, "dep-1", 20000, []byte(`["default"]`))
	addPort(t, st, "dep-1", 39999, []byte(`["default"]`))

	m, err := a.BuildModel(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ports := m.Deployments[0].Ports
	if len(ports) != 2 || ports[0].HostPort != 20000 || ports[1].HostPort != 39999 {
		t.Fatalf("ports = %+v, want 20000 and 39999", ports)
	}
}

func TestBuildModel_EgressNoneBlocksEgress(t *testing.T) {
	a, fake, _, st := newTestApplier(t, defaultFleet())
	createDep(t, st, "dep-1", testCompose, "none")
	addNetwork(t, fake, "dep-1", "10.89.1.0/24")

	m, err := a.BuildModel(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if m.Deployments[0].EgressAllowed {
		t.Fatal("egress: none must set EgressAllowed=false")
	}
}

// noBridgePodman wraps a podman.Client and reports an empty bridge
// interface for every network.
type noBridgePodman struct{ podman.Client }

func (n noBridgePodman) InspectNetwork(ctx context.Context, name string) (podman.NetworkInfo, error) {
	info, err := n.Client.InspectNetwork(ctx, name)
	info.Interface = ""
	return info, err
}
