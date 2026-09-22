// SPDX-License-Identifier: Apache-2.0

// Package quota enforces per-deployment disk quotas on the volumes
// backing a deployment (spec §6.2, task 27). The backend is XFS project
// quotas applied with xfs_quota(8) on the dedicated data disk, which the
// installer (task 42) formats with the prjquota mount option and points
// Podman's graph root and volume path at.
//
// The engine (task 21) depends only on the Manager interface; tests and
// quota-less hosts use Noop. The XFS backend allocates one project id per
// (deployment, resource) from a base configured in quota.project_id_base,
// persists the mapping in the state store's quota_projects table, and
// re-applies the project inheritance flag and limit on every call so a
// recreated volume directory is re-quota'd (the reconciler calls Apply
// every pass; it is cheap and idempotent).
//
// What this package must NOT do: enforce quotas on image storage or on
// container writable layers (documented limitation — writable layers live
// on the same XFS but are not per-deployment limited), and it must never
// fail a deployment because quotas are unavailable unless
// quota.required is set: Apply degrades to a warning-only no-op when the
// mount lacks prjquota.
package quota
