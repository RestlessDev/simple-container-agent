-- SPDX-License-Identifier: Apache-2.0
-- Migration 0001: initial schema. Never edit a released migration; add a
-- new NNNN_name.sql instead.

CREATE TABLE kv (key TEXT PRIMARY KEY, value BLOB NOT NULL, updated_at TEXT NOT NULL);

CREATE TABLE deployments (
  id TEXT PRIMARY KEY,
  state TEXT NOT NULL,                 -- creating|running|stopped|partial|failed|deleting|backing_up|restoring
  desired TEXT NOT NULL,               -- running|stopped
  spec_json BLOB NOT NULL,             -- the accepted apitypes.DeploymentRequest with secrets removed
  spec_hash TEXT NOT NULL,
  idmap_index INTEGER NOT NULL UNIQUE, -- user-namespace block index (SPEC-AMENDMENTS A1)
  hostnames_json TEXT NOT NULL DEFAULT '[]',
  labels_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL);

CREATE TABLE services (
  deployment_id TEXT NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
  name TEXT NOT NULL, container_id TEXT NOT NULL DEFAULT '', image_ref TEXT NOT NULL,
  image_digest TEXT NOT NULL DEFAULT '', spec_hash TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT 'created', restart_count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (deployment_id, name));

CREATE TABLE ports (
  deployment_id TEXT NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
  service TEXT NOT NULL, container_port INTEGER NOT NULL, protocol TEXT NOT NULL,
  host_port INTEGER NOT NULL UNIQUE, kind TEXT NOT NULL, groups_json TEXT NOT NULL DEFAULT '["default"]',
  hostnames_json TEXT NOT NULL DEFAULT '[]',
  PRIMARY KEY (deployment_id, service, container_port, protocol));

CREATE TABLE volumes (
  deployment_id TEXT NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
  name TEXT NOT NULL, quota_bytes INTEGER NOT NULL DEFAULT 0, project_id INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (deployment_id, name));

CREATE TABLE secrets (
  deployment_id TEXT NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
  name TEXT NOT NULL, blob BLOB NOT NULL, PRIMARY KEY (deployment_id, name));

CREATE TABLE operations (
  id TEXT PRIMARY KEY, deployment_id TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL,
  state TEXT NOT NULL,                 -- pending|running|succeeded|failed
  progress_json TEXT NOT NULL DEFAULT '[]', result_json TEXT NOT NULL DEFAULT 'null', error_json TEXT NOT NULL DEFAULT 'null',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL);

CREATE TABLE idempotency (
  key TEXT PRIMARY KEY, method TEXT NOT NULL, path TEXT NOT NULL, request_hash TEXT NOT NULL,
  status INTEGER NOT NULL, response BLOB NOT NULL, created_at TEXT NOT NULL);

CREATE TABLE events (seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, type TEXT NOT NULL, deployment_id TEXT NOT NULL DEFAULT '', data_json TEXT NOT NULL DEFAULT '{}');

CREATE TABLE outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL, body BLOB NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_at TEXT NOT NULL, created_at TEXT NOT NULL);

CREATE TABLE metrics_host (ts INTEGER NOT NULL, resolution INTEGER NOT NULL, data_json BLOB NOT NULL, PRIMARY KEY (ts, resolution));

CREATE TABLE metrics_service (ts INTEGER NOT NULL, resolution INTEGER NOT NULL, deployment_id TEXT NOT NULL, service TEXT NOT NULL, data_json BLOB NOT NULL, PRIMARY KEY (ts, resolution, deployment_id, service));

CREATE TABLE backups (id TEXT PRIMARY KEY, deployment_id TEXT NOT NULL, target TEXT NOT NULL, state TEXT NOT NULL, manifest_json BLOB NOT NULL DEFAULT 'null', created_at TEXT NOT NULL);

CREATE TABLE tombstones (id TEXT PRIMARY KEY, deleted_at TEXT NOT NULL);

-- schema_migrations is owned by the migration runner (migrate.go), which
-- creates it with IF NOT EXISTS before applying migrations.
