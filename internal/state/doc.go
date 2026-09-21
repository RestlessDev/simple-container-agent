// SPDX-License-Identifier: Apache-2.0

// Package state is the agent's durable store of intent and metadata:
// deployments, services, ports, volumes, operations, idempotency keys,
// events, the webhook outbox, metrics history)Skip, and backups. Podman is
// the source of truth for what is running; this database is the source of
// truth for what should exist. Later tasks use only the typed methods,
// never raw SQL.
package state
