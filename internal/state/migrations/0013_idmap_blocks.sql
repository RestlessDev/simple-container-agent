-- SPDX-License-Identifier: Apache-2.0
-- Migration 0013: a deployment may own several consecutive user-namespace
-- blocks (idmap_index .. idmap_index + idmap_blocks - 1). Deployments with
-- a nested-containers service need room for subordinate ids inside the
-- container (guide §12.5).
ALTER TABLE deployments ADD COLUMN idmap_blocks INTEGER NOT NULL DEFAULT 1;
