-- SPDX-License-Identifier: Apache-2.0
-- Migration 0007: reconciler crash-loop mark (task 31). The in-memory
-- restart history lives in the reconciler; this table only persists the
-- crashlooping mark so it survives agent restarts. The CP clears it by
-- acting on the deployment (update/delete).
CREATE TABLE restart_history (
  deployment_id TEXT PRIMARY KEY REFERENCES deployments(id) ON DELETE CASCADE,
  crashlooping_at TEXT NOT NULL);
