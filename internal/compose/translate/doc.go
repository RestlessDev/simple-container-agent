// SPDX-License-Identifier: Apache-2.0

// Package translate converts a policy-approved compose.Project plus
// deployment context into an ordered Plan of Podman resources. It is a
// pure function: no I/O, deterministic output, and every resource is
// labelled so the reconciler can find, compare and delete it without
// trusting the database.
//
// Naming (all lower-case): container scagent-<dep>-<service>-1,
// network scagent-<dep>-<net>, volume scagent-<dep>-<vol>, secret
// scagent-<dep>-<name>, anonymous volume scagent-<dep>-<service>-anon-<hash>.
// Labels: scagent.managed=true, scagent.deployment, scagent.service,
// scagent.revision, scagent.spec-hash (first 16 hex of the canonical
// container spec, computed without the revision/spec-hash labels so
// updates are not mistaken for drift).
//
// Hardening (spec §12.2) is applied to every container regardless of
// compose content: NoNewPrivileges, CapDrop=[ALL] plus a minimal
// add-back set (DefaultCapAddBack), Init, a PID limit, a mandatory
// memory limit, the deployment IDMap, capped log rotation, and the
// CgroupParent. Compose cap_add values are unioned with the add-back
// set. Secrets are referenced by name only; values are created by the
// engine (task 19+).
package translate
