-- SPDX-License-Identifier: Apache-2.0
-- Migration 0005: deployment revisions (guide §11.5). The current
-- revision lives on deployments.revision; deployment_revisions keeps
-- the last 3 accepted specs so a failed update can roll back.
ALTER TABLE deployments ADD COLUMN revision INTEGER NOT NULL DEFAULT 1;

CREATE TABLE deployment_revisions (
  deployment_id TEXT NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
  revision INTEGER NOT NULL,
  spec_json BLOB NOT NULL,
  spec_hash TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (deployment_id, revision));
