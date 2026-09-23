-- SPDX-License-Identifier: Apache-2.0
-- Migration 0010: webhook delivery state (task 35). webhook_config
-- holds the registered URL and event filter (single row, id = 1);
-- webhook_cursor is the last acknowledged event seq so delivery
-- resumes across agent restarts without loss.
CREATE TABLE webhook_config (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  url TEXT NOT NULL,
  events TEXT NOT NULL DEFAULT '["*"]'
);
CREATE TABLE webhook_cursor (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  seq INTEGER NOT NULL DEFAULT 0
);
