-- SPDX-License-Identifier: Apache-2.0
-- Migration 0002: host port allocations (task 19). The allocator's
-- bookkeeping: which (deployment_id, service, container_port, protocol)
-- key holds which host port. UNIQUE(host_port, protocol) lets TCP and UDP
-- share a number (guide §13.1). Never edit a released migration; add a
-- new NNNN_name.sql instead.

CREATE TABLE port_allocations (
  deployment_id TEXT NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
  service TEXT NOT NULL,
  container_port INTEGER NOT NULL,
  protocol TEXT NOT NULL,
  host_port INTEGER NOT NULL,
  PRIMARY KEY (deployment_id, service, container_port, protocol),
  UNIQUE (host_port, protocol)
);
