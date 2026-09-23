-- SPDX-License-Identifier: Apache-2.0
-- Migration 0011: registration identity (task 36). One row (id = 1)
-- holding the registration result: agent id, the CP signing keys and
-- TLS client pins (trust anchors), the assigned tunnel, and the host
-- ids recorded at registration for clone detection.
CREATE TABLE identity (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  agent_id TEXT NOT NULL,
  cp_url TEXT NOT NULL,
  cp_keys_json TEXT NOT NULL,
  tls_client_spki_json TEXT NOT NULL,
  tunnel_ip TEXT NOT NULL,
  overlay_cidr TEXT NOT NULL,
  tunnel_mode TEXT NOT NULL,
  machine_id TEXT NOT NULL,
  cloud_instance_id TEXT NOT NULL DEFAULT '',
  registered_at TEXT NOT NULL
);
