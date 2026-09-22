// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"fmt"
	"net/netip"
)

// Model is the complete description of desired firewall state. Render
// sorts Deployments by DeploymentID and Groups by Name defensively, so
// callers may pass them in any order.
type Model struct {
	Mode            string // "wireguard" | "direct" (fleet config data_path)
	TunnelInterface string // "wg-sca" (wireguard mode only)
	APIPort         int    // 0 disables the API rule
	SSHPort         int    // 0 closes SSH entirely
	WGPort          int    // 0 disables the WireGuard UDP rule (wireguard mode)
	APIAllowed      []netip.Prefix
	SSHAllowed      []netip.Prefix
	Deployments     []Deployment
	Groups          []Group
}

// Deployment is one deployment's firewall contribution.
type Deployment struct {
	DeploymentID  string
	Bridge        string // the Podman network bridge interface
	Subnets       []netip.Prefix
	Ports         []PortRule
	EgressAllowed bool // network.egress != "none"
}

// PortRule is one published host port. Proto is "tcp" or "udp"; the
// port is reachable from the union of Groups; an empty Groups list
// allows nobody (the builder defaults to ["default"] before this point).
type PortRule struct {
	Proto    string
	HostPort int
	Groups   []string
}

// Group is the resolved member set of one proxy group. The SAME set is
// used for tcp and udp ports.
type Group struct {
	Name    string
	Members []Member
}

// Member is one proxy source. Label is the peer name / host / cidr
// string, emitted only as a comment; Prefix is the tunnel_ip/32
// (wireguard) or the direct-mode prefix.
type Member struct {
	Label  string
	Prefix netip.Prefix
}

// validate checks every safety rail before any output is produced.
func (m Model) validate() error {
	if m.Mode != "wireguard" && m.Mode != "direct" {
		return fmt.Errorf("firewall: mode %q must be \"wireguard\" or \"direct\"", m.Mode)
	}
	if m.Mode == "wireguard" && !validIface(m.TunnelInterface) {
		return fmt.Errorf("firewall: tunnel interface %q is not a valid interface name", m.TunnelInterface)
	}
	for _, p := range []struct {
		name string
		port int
	}{{"api_port", m.APIPort}, {"ssh_port", m.SSHPort}, {"wg_port", m.WGPort}} {
		if p.port < 0 || p.port > 65535 {
			return fmt.Errorf("firewall: %s %d out of range", p.name, p.port)
		}
	}
	for _, p := range m.APIAllowed {
		if !p.IsValid() {
			return fmt.Errorf("firewall: invalid APIAllowed prefix %v", p)
		}
	}
	for _, p := range m.SSHAllowed {
		if !p.IsValid() {
			return fmt.Errorf("firewall: invalid SSHAllowed prefix %v", p)
		}
	}
	for _, d := range m.Deployments {
		if !validName(d.DeploymentID) {
			return fmt.Errorf("firewall: deployment id %q is not a valid name", d.DeploymentID)
		}
		// An empty Bridge is allowed: the builder falls back to subnet
		// matching when the network's bridge interface is unknown.
		if d.Bridge != "" && !validIface(d.Bridge) {
			return fmt.Errorf("firewall: bridge %q is not a valid interface name", d.Bridge)
		}
		for _, s := range d.Subnets {
			if !s.IsValid() {
				return fmt.Errorf("firewall: deployment %s has invalid subnet %v", d.DeploymentID, s)
			}
		}
		for _, pr := range d.Ports {
			if pr.Proto != "tcp" && pr.Proto != "udp" {
				return fmt.Errorf("firewall: deployment %s port %d has protocol %q, want tcp or udp", d.DeploymentID, pr.HostPort, pr.Proto)
			}
			if pr.HostPort < 1 || pr.HostPort > 65535 {
				return fmt.Errorf("firewall: deployment %s port %d out of range", d.DeploymentID, pr.HostPort)
			}
			for _, g := range pr.Groups {
				if !validName(g) {
					return fmt.Errorf("firewall: deployment %s port %d references invalid group %q", d.DeploymentID, pr.HostPort, g)
				}
			}
		}
	}
	for _, g := range m.Groups {
		if !validName(g.Name) {
			return fmt.Errorf("firewall: group name %q is not a valid name", g.Name)
		}
		for _, mem := range g.Members {
			if !mem.Prefix.IsValid() {
				return fmt.Errorf("firewall: group %s has invalid member prefix %v", g.Name, mem.Prefix)
			}
		}
	}
	return nil
}

// validName accepts the identifier charset used for deployment ids and
// group names: letters, digits, '-' and '_'.
func validName(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

// validIface accepts interface names: letters, digits, '-', '_' and '.'.
func validIface(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
		default:
			return false
		}
	}
	return true
}
