// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"

	"github.com/RestlessDev/simple-container-agent/internal/compose"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// GroupSource is implemented by task 37 (fleet config). It returns the
// RESOLVED state of the applied bundle: the mode (data_path), the proxy
// groups as member sets (peers -> tunnel_ip/32, direct {cidr}/{host} ->
// resolved prefixes), and the API sources (peers with api:true in
// wireguard mode, api_sources in direct mode).
type GroupSource interface {
	Groups(ctx context.Context) (FleetNetwork, error)
}

// FleetNetwork is the resolved fleet network state.
type FleetNetwork struct {
	Mode       string // "wireguard" | "direct"
	Groups     []Group
	APIAllowed []netip.Prefix
}

// BuildModel assembles the firewall Model from the state store
// (deployments and their port rows), Podman (network bridges and
// subnets), the fleet GroupSource and the agent config.
func (a *Applier) BuildModel(ctx context.Context) (Model, error) {
	fn, err := a.Groups.Groups(ctx)
	if err != nil {
		return Model{}, fmt.Errorf("firewall: fleet groups: %w", err)
	}
	m := Model{
		Mode:            fn.Mode,
		TunnelInterface: a.Cfg.Wireguard.Interface,
		APIPort:         a.Cfg.Agent.APIPort,
		SSHPort:         22, // reserved port, see config.Policy
		WGPort:          a.Cfg.Wireguard.ListenPort,
		APIAllowed:      fn.APIAllowed,
		SSHAllowed:      parseCIDRs(a.Cfg.Firewall.AdminSSHCIDRs),
		Groups:          fn.Groups,
	}
	deps, err := a.Store.ListDeployments(ctx, state.DeploymentFilter{})
	if err != nil {
		return Model{}, err
	}
	for _, dep := range deps {
		d, err := a.buildDeployment(ctx, dep)
		if err != nil {
			return Model{}, fmt.Errorf("firewall: deployment %s: %w", dep.ID, err)
		}
		m.Deployments = append(m.Deployments, d)
	}
	return m, nil
}

// buildDeployment derives one deployment's firewall contribution: the
// bridge and subnets of its Podman networks (from InspectNetwork), its
// published ports (from the state port rows), and its egress policy.
// Stopped deployments keep their rules (fewer changes; the ports are
// simply unreachable because no container listens).
func (a *Applier) buildDeployment(ctx context.Context, dep state.Deployment) (Deployment, error) {
	var spec apitypes.DeploymentRequest
	if err := json.Unmarshal(dep.SpecJSON, &spec); err != nil {
		return Deployment{}, fmt.Errorf("spec: %w", err)
	}
	project, err := compose.Parse(ctx, []byte(spec.Compose), spec.Env, dep.ID)
	if err != nil {
		return Deployment{}, fmt.Errorf("compose: %w", err)
	}
	d := Deployment{
		DeploymentID:  dep.ID,
		EgressAllowed: spec.Network == nil || spec.Network.Egress != "none",
	}
	// Networks, sorted by name (compose.Parse sorts). The first
	// network's bridge is the deployment's Bridge; all subnets are
	// collected for the subnet-matching jumps.
	for _, nc := range project.Networks {
		info, err := a.Podman.InspectNetwork(ctx, "scagent-"+dep.ID+"-"+nc.Name)
		if err != nil {
			// A missing network means no container is reachable on it:
			// contribute no rules for this network rather than failing
			// the whole firewall (which would poison every other
			// deployment and break agent startup). It is re-added once
			// the network exists again.
			if errors.Is(err, podman.ErrNotFound) {
				continue
			}
			return Deployment{}, fmt.Errorf("network %s: %w", nc.Name, err)
		}
		if d.Bridge == "" {
			d.Bridge = info.Interface
		}
		for _, s := range info.Subnets {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return Deployment{}, fmt.Errorf("network %s subnet %q: %w", nc.Name, s, err)
			}
			d.Subnets = append(d.Subnets, p)
		}
	}
	// Published ports. Groups default to ["default"] (the state store
	// writes that when the overlay sets none).
	rows, err := a.Store.ListPorts(ctx, dep.ID)
	if err != nil {
		return Deployment{}, err
	}
	for _, row := range rows {
		groups := []string{"default"}
		if len(row.GroupsJSON) > 0 {
			if err := json.Unmarshal(row.GroupsJSON, &groups); err != nil {
				return Deployment{}, fmt.Errorf("port %d groups: %w", row.HostPort, err)
			}
		}
		d.Ports = append(d.Ports, PortRule{Proto: row.Protocol, HostPort: row.HostPort, Groups: groups})
	}
	return d, nil
}

// parseCIDRs parses the configured admin SSH CIDRs; an invalid entry is
// skipped (the config validator rejects it earlier, so this only guards
// against hand-edited files).
func parseCIDRs(in []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range in {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}
