// SPDX-License-Identifier: Apache-2.0

// Package capacity decides whether a new or changed deployment fits on
// this host (guide §14): memory and CPU count while a deployment is
// running, disk, host ports and the deployment count while it exists.
// The ledger computes committed usage from the stored desired state
// (deployment specs + desired run state), never from Podman, so the
// numbers are stable and testable; host disk pressure, by contrast, is a
// real statfs reading through a DiskProbe. Every refusal uses exactly
// one canonical code: insufficient_capacity (the resource is in details)
// or host_disk_low; an undeterminable memory limit is a 400
// invalid_request, not a capacity problem.
package capacity
