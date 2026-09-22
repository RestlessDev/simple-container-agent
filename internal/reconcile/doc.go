// SPDX-License-Identifier: Apache-2.0

// Package reconcile is the periodic and event-driven loop that makes
// reality match the desired state in SQLite (task 31): restart what
// should run, recreate what is missing or drifted, clean orphans,
// re-apply firewall/quota, and update the cached last-observed state.
// It is also the crash-recovery mechanism: after any restart, one pass
// repairs partial operations.
//
// The rule set lives in decide, a pure function over snapshots
// (desired + observed + history); a separate execute step applies the
// actions. That split keeps the rules testable without Podman.
package reconcile
