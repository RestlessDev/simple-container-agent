// SPDX-License-Identifier: Apache-2.0

// Package ports allocates host ports for published container ports
// (guide §13.1): deterministic, collision-free across deployments,
// persisted in the port_allocations table, and verified against what is
// actually free on the host. It must never hand out a reserved port
// (agent API, SSH, WireGuard) and must keep allocations stable for the
// life of a deployment, releasing them only on delete or when a PUT
// removes the port key. It must not bind published ports itself (Podman
// does that) and must not touch firewall rules (task 28).
package ports
