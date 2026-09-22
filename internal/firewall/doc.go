// SPDX-License-Identifier: Apache-2.0

// Package firewall renders the agent's nftables ruleset (table
// `inet scagent`) from a description of desired state (task 28). Render
// is a pure function: no I/O, deterministic, fully golden-tested.
// Applying the ruleset (task 29) is a separate concern.
//
// Threat model (spec §3.5, SPEC-AMENDMENTS A4/A5): only the agent API
// (on the tunnel IP, or per api_sources in direct mode) and SSH are
// reachable from outside; published container ports are reachable only
// from the members of the proxy group(s) named by each port; containers
// cannot reach the host's services or other deployments; egress to the
// internet is allowed unless network.egress is "none".
//
// Because netavark DNATs published ports, the forward hook sees the
// post-DNAT destination; rules match `ct original proto-dst` (the port
// the user connected to). Base chains are registered at priority -5 so
// they run before netavark's own rules at 0.
package firewall
