-- SPDX-License-Identifier: Apache-2.0
-- Migration 0002: host metrics history (task 32). Raw 5 s samples are
-- downsampled to 60 s buckets; both live in one table keyed by
-- (resolution, ts_unix). Retention: raw 24 h, downsampled 7 days.
CREATE TABLE host_metrics (
  ts_unix     INTEGER NOT NULL,          -- bucket start, seconds UTC
  resolution  INTEGER NOT NULL,          -- 5 (raw) or 60 (downsampled)
  sample_json TEXT    NOT NULL,          -- the guide 15.2 host sample, marshalled
  PRIMARY KEY (resolution, ts_unix)
) WITHOUT ROWID;
