# Control-Plane Integration Guide

**Audience:** developers building a control plane (CP) that deploys and manages containers on VMs running `simple-container-agent`.

The complete reference is the repository [README](../../README.md): *Deploying agents to new VMs*, *Implementation status*, and the API and Integration Guide (§1–§22). This page is the short version with pointers into it.

## What you build

1. **Keys** (README §4.1): an Ed25519 signing key per environment (plus a `read-only` key for monitoring) and a client TLS certificate whose key the agents pin. `scactl keygen --dir <dir>` produces a usable set.
2. **A core** (§4.2–4.3): your CP and reverse proxy sharing a network namespace with the `scagent-wg` WireGuard sidecar, reachable on UDP `51820` at a stable address.
3. **Three agent → CP endpoints** (§5.3): `POST /api/agents/register`, `POST /api/agents/{id}/heartbeat`, `GET /api/agents/{id}/config`. In Go, `pkg/cpkit` provides them: `Registrar` (token check, overlay allocation via `NewOverlayAllocator`, peer files via `FilePeerWriter`, idempotent retry window, `409` for an already-registered VM), `HeartbeatHandler`, `ConfigHandler` (ETag/`304`), and `NewAgentVerifier` / `VerifyWebhook` / `SeqDeduper` for the agent's signed requests and webhook batches. `fakecp/` shows them wired together.
4. **Agent provisioning**: setup codes (§5.1; `cpkit.SetupCodes`, `apitypes.EncodeSetupCode`) and cloud-init user-data (README *Deploying agents to new VMs*).
5. **An agent API client** (§7–§9): mutual TLS with SPKI pinning, an Ed25519 signature on every request, sealed secrets. In Go use `pkg/client` (every route; `client.RouteTable` is checked against the server's routes by a test) and `pkg/client/helpers` (`SealValue`, `SealForAgent`, `SignFleetConfig`). In any other language implement §7.2 and §8 and check them against `docs/spec/testvectors/`.
6. **Fleet configuration** (§17): a signed bundle per generation, pushed with `PUT /v1/agent/config` and served for pull from `GET /api/agents/{id}/config`.
7. **Reconciliation** (§19): persist intent, use `Idempotency-Key`, keep operation ids, consume events/webhooks by `seq`, periodically re-list deployments.

## Calling the agent

- Base URL `https://<agent tunnel IP>:8443/v1`, reachable only through the tunnel (or the VM address in direct mode).
- Long-running calls return `202` + an operation (`Location: /v1/operations/{id}`); poll it or add `?wait=true` (§9.3).
- Errors are `{ "error": { "code", "message", "details" } }`; handle by `code` (§20).
- Lists are `{ "items": [...], "next": ... }`; only `GET /deployments` paginates (§9.5).

## Deployments

`POST /v1/deployments` with `deployment_id`, `compose` (YAML as a string) and the overlay fields (`resources`, `services`, `volumes`, `hostnames`, `network`, `post_deploy`, `backup`, `labels`, `env`, `env_secret`, `registry_auth`) — §11.1. Validate first with `POST /v1/compose/validate` or `?dry_run=true`. Store the returned `ports` (`host_ip:host_port` per `(service, container_port, protocol)`) in your routing table (§13). Lifecycle: `start`, `stop`, `restart`, `redeploy`, `PUT`, `PATCH`, `PUT …/hostnames`, `DELETE` (§11.4–§11.5).

To lint compose files without an agent (CI, a package linter, a runtime that has no agent), import the Go package `pkg/compose` (`compose.Parse`, `compose.Check`): it is the agent's own parser and policy, with the same rule ids (§12).

### Relaxed confinement (sudo, Podman inside a container)

`services.<name>.allow_setuid: true` (sudo works) and `services.<name>.profile: "nested"` (rootless Podman inside the container) are overlay-only and need three gates (`profile: "builder"`, for Buildah image builds, works the same way with `image_builds` and `builder_not_allowed`): the operator's local `features.allow_setuid` / `features.nested_containers`, your fleet config's `feature_flags` of the same names, and the request (§12.5). Before placing such a stack, check `capabilities.allow_setuid` / `capabilities.nested_containers` in `GET /v1/agent/info` and that the agent is v0.2 or later; push the flag in fleet config. A closed gate is `422 policy_violation` (`setuid_not_allowed` / `nested_not_allowed`) whose message names the gate; a dry run shows it too. Images that run Podman inside should write `SCA_NESTED_SUBID_START:SCA_NESTED_SUBID_COUNT` into `/etc/subuid` and `/etc/subgid` for their user at start. Set the profile at create time where you can: adding it later can fail with `409 conflict` (`reason: "idmap_range"`), fixed by backup and restore.

## Backups and migration

Targets (`PUT /v1/agent/backup-targets` or fleet config), backups (`POST /v1/deployments/{id}/backups`), discovery (`GET /v1/backups?target=&prefix=`), restore as a create with `restore_from` and a re-sealed data key, verify, delete — §16, including the migration recipe in §16.7. For databases that must stay up, use `consistency: "hooks"` with `services.<name>.backup_hooks` (`pre`: dump into a volume, `post`: clean up) instead of `stop`; failed `post` hooks appear as `hook_warnings` (§16.3).

## Host restarts

Security updates sometimes need a host restart. Add `"host_restarts": {"enabled": true}` to the fleet config to let agents plan them at night with 24 hours' notice. The heartbeat then carries `host_restart` with `state`, `reasons`, `scheduled_at` and `latest_at`, and a `host.restart_scheduled` event is sent (§18.6).

To build "a restart is planned, delay it?" into your product:

1. On `state: "scheduled"`, notify the organizations with deployments on that agent.
2. When someone delays, call `PUT /v1/agent/host-restart` with the new `scheduled_at`, no later than `latest_at` (Go: `client.ScheduleHostRestart`). Several organizations can share a host: decide whose delay wins, the agent takes the last time you send.
3. Treat the next heartbeat as the confirmation. On `host.restarted`, tell them it is done, and look at `not_running`.

Doing nothing lets the restart happen at the planned time.

## Monitoring

A deployment can be `running` while one of its services is not: check `services_down` on the deployment, and `deployments.degraded` in the heartbeat (§2).

`GET /v1/agent/health`, `GET /v1/agent/capacity`, heartbeats, events (`GET /v1/events?since=<seq>`, webhooks via `PUT /v1/agent/webhooks`), metrics (`/v1/metrics/*`, Prometheus text at `/v1/metrics/prometheus`) — §10, §14, §15.
