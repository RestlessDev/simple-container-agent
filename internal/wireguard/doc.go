// SPDX-License-Identifier: Apache-2.0

// Package wireguard brings up and maintains the agent's WireGuard
// interface wg-sca to the core (spec §3.2, guide 6.1, task 30). The
// agent does not implement WireGuard in Go: it drives the `wg` and `ip`
// binaries through sys.Runner, and config is applied with `wg syncconf`
// from a rendered file on stdin so changes never tear the tunnel down.
//
// MTU (guide 6.4): the tunnel MTU is the default-route NIC's MTU minus
// 80 (1420 for a 1500 NIC, 1380 for a 1460 GCP NIC), clamped to 1420
// when the NIC MTU cannot be read. Verified in the VM with
// `ping -M do -s <mtu-28>` across the tunnel (integration test).
//
// Each peer's AllowedIPs is exactly that peer's tunnel_ip/32 — never
// the overlay CIDR, never 0.0.0.0/0 — so agent egress does not traverse
// the tunnel and tenants cannot use it to reach other agents. Only the
// peer(s) that own core_endpoint get an Endpoint; other peers are
// learned from authenticated packets. The core_endpoint DNS name is
// re-resolved every 60 s; an IP change is applied with syncconf.
//
// Before creating the interface the manager refuses to come up when the
// overlay CIDR overlaps any local route or interface address (ignoring
// the default route and wg-sca itself): ErrOverlayConflict, reported by
// registration as overlay_conflict and by health as wireguard.ok=false.
package wireguard
