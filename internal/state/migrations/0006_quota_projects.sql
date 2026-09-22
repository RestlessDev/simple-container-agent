-- SPDX-License-Identifier: Apache-2.0
-- Migration 0006: XFS project-quota id allocation (task 27). One row per
-- (deployment, resource) pair enforced by the quota backend; project_id
-- is the kernel-visible XFS project id, allocated from config's
-- quota.project_id_base and never reused while the deployment exists.
CREATE TABLE quota_projects (
  project_id INTEGER PRIMARY KEY,
  deployment_id TEXT NOT NULL,
  resource_key TEXT NOT NULL,
  UNIQUE (deployment_id, resource_key));

CREATE INDEX quota_projects_deployment_idx ON quota_projects(deployment_id);
