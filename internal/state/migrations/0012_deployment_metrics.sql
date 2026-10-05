-- SPDX-License-Identifier: Apache-2.0
-- Migration 0012: per-deployment metrics history (task 33). Raw 5 s
-- samples are downsampled to 60 s buckets; both live in one table
-- keyed by (deployment_id, resolution, ts_unix). Retention: raw 24 h,
-- downsampled 7 days. Deleting a deployment deletes its rows.
CREATE TABLE deployment_metrics (
  deployment_id TEXT    NOT NULL,
  ts_unix       INTEGER NOT NULL,          -- bucket start, seconds UTC
  resolution    INTEGER NOT NULL,          -- 5 (raw) or 60 (downsampled)
  sample_json   TEXT    NOT NULL,          -- the guide 15.2 deployment sample, marshalled
  PRIMARY KEY (deployment_id, resolution, ts_unix)
) WITHOUT ROWID;
