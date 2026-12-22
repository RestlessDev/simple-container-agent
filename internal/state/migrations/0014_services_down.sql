-- SPDX-License-Identifier: Apache-2.0
-- Migration 0014: whether a service that should be running is not (the
-- reconciler's verdict at its last pass; services_down in the API).
ALTER TABLE services ADD COLUMN down INTEGER NOT NULL DEFAULT 0;
