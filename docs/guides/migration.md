# Migration Guide

## Moving a deployment between agents

Migration is backup + restore (README §16.7):

1. `POST /v1/deployments/{id}/backups` on the old agent with `"consistency": "stop"` and your recipient key; wait for the operation. The stack is restarted after the snapshot.
2. Read `<prefix>/<deployment_id>/<backup_id>/manifest.json` from the bucket (or `GET /v1/backups?target=…` on any agent), unwrap the data key with your recipient private key (§16.2), seal `{"kid","data_key"}` to the **new** agent's `enc` key with AAD `<new deployment id>|restore_key`.
3. `POST /v1/deployments` on the new agent with `restore_from` (and optional `overrides`); it allocates fresh host ports and returns the deployment.
4. Switch your proxy routes to the new `(tunnel_ip, host_port)`, verify, then `DELETE /v1/deployments/{id}` on the old agent.

For less downtime: a `live` backup and restore first, then a short `stop` backup for the final copy (there are no incremental backups yet, so the second backup is a full one). `run: once` post-deploy scripts run again on the restored deployment; make them idempotent.

## Replacing a VM

Agents are replaceable; the CP holds the specs and backups hold the data (§18.5). Provision a new VM with a new setup code, restore or redeploy its deployments there, decommission the old agent (`POST /v1/agent/decommission`), remove its peer file and destroy it.

## Bringing existing containers under the agent

There is no adoption of running containers. Express each stack as a compose document plus overlay (§11.1), copy its data in through a backup of a fresh deployment or by restoring into it, and switch traffic.

## Agent versions

The API is `v1` (`GET /v1/agent/info` lists `api_versions`). Within `v1` fields and endpoints are only added. Agents upgrade in place with `POST /v1/agent/upgrade` and keep the previous binary for automatic rollback.
