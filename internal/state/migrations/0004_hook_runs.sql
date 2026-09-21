-- SPDX-License-Identifier: Apache-2.0
-- Migration 0004: post-deploy hook runs (task 22). One row per
-- (deployment, hook) keyed by hex(sha256(service + "\x00" + script)),
-- so reordering hooks does not re-run them and editing a script does.
-- Never edit a released migration; add a new NNNN_name.sql instead.

CREATE TABLE hook_runs (
  deployment_id TEXT NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
  hook_key TEXT NOT NULL,
  ran_at TEXT NOT NULL,
  PRIMARY KEY (deployment_id, hook_key)
);
