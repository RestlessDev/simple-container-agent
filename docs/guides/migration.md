# Migration Guide

How to move workloads into, within, and out of a fleet managed by
`simple-container-agent`.

## From a plain Docker/Podman host

`simple-container-agent` manages Podman compose-style stacks. To adopt an
existing host:

1. Install the agent (see the operator guide).
2. Encode each existing stack as a compose project and deploy it via the
   control plane. The agent applies the same resource limits and network
   model you would configure by hand, but it owns the lifecycle.
3. Point your load at the published tunnel endpoints instead of raw host
   ports. Support host networking in the stack only where you must; the
   default is internal + tunnel publication.

Running containers are owned by Podman; an agent restart or upgrade never
restarts them. Only explicit lifecycle calls change workload
state.

## Moving between VMs

Because state is in the control plane and workloads are Podman containers,
you can drain a VM (stop deployments, wait, decommission) and re-provision
another:

1. `POST /v1/agent/decommission` drains and deregisters the agent.
2. Provision and register a replacement VM.
3. Let the control plane reschedule the deployments to the new VM.

## Backup and restore (the safety net)

Backups are client-side encrypted to S3-compatible targets:

- **Back up** with `POST /v1/deployments/{id}/backups` (choose consistency
  `stop`, `hooks`, or `live`).
- **Verify** a restore source with `POST /v1/deployments/{id}/backups/verify`
  before trusting it.
- **Restore** by creating a deployment with `restore_from` set to a target
  and backup id. The agent unseals the data key, downloads, verifies the
  manifest MAC and parts, and rebuilds the stack.

The archive format and key wrapping are documented in the backup spec
(guide §16.1–§16.6). Keep a copy of the owner keys that wrapped the data
key; without them a backup cannot be decrypted even by the agent.

## From v0.x to v1.0

The API is `v1`. If you relied on draft (pre-1.0) endpoints, re-check the
exact routes in `docs/api/openapi.yaml`; the client `RouteTable` is the
authoritative list of current routes.

## Rollback

The daemon keeps the previous binary at `scagent.prev` across updates. If
a newly updated agent does not report healthy within 60 seconds it rolls
back automatically. You can force a rollback as an operator with
`systemctl restart scagent` if you need to return to the previous release
during troubleshooting (see the troubleshooting guide).
