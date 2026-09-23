-- SPDX-License-Identifier: Apache-2.0
-- Migration 0009: events gain the service column (task 34). The
-- guide 15.3 event has a top-level service field; it must survive
-- agent restarts with the rest of the event.
ALTER TABLE events ADD COLUMN service TEXT NOT NULL DEFAULT '';
