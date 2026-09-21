-- SPDX-License-Identifier: Apache-2.0
-- Migration 0003: last_error_json on deployments (task 21). The guide
-- §11.1 response carries last_error on the deployment; a failed create
-- keeps the row with the canonical error. Never edit a released
-- migration; add a new NNNN_name.sql instead.

ALTER TABLE deployments ADD COLUMN last_error_json TEXT NOT NULL DEFAULT 'null';
