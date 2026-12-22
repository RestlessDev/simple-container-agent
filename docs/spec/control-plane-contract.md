# Control-Plane Contract

What a control plane (CP) must implement so agents can register, stay in sync and be managed. One agent binary serves any CP: which CP an agent belongs to is decided at first boot by its setup code. Field-level detail is in the API guide (the body of the repository [README](../../README.md)); section numbers below refer to it.

## Channels

- **Agent → CP:** ordinary HTTPS to the CP's public base URL `u` (from the setup code). Registration carries the one-time token; every later call is signed by the agent's identity key with the same scheme as §7.2 (`X-SCA-Key-Id` = `agent_id`, verify with the registered `public_keys.sign`, ±60 s window, nonce cache).
- **CP → Agent:** the `/v1` API at `https://<agent tunnel IP>:8443`, through the WireGuard tunnel, with mutual TLS (pinned keys, no CA) and a signature on every request (§7).

## Endpoints the CP serves

| Endpoint | Purpose | Reference |
|---|---|---|
| `POST {u}/api/agents/register` | Body: `token`, `agent` (version, machine/instance ids), `public_keys` (`sign`, `enc`, `wg`, `tls_spki`), `labels`, `facts`. Validate the token (single use, unexpired, bound to the VM record), allocate a tunnel IP, write the agent's peer file on the core, answer `agent_id`, `cp` keys and client pins, `tunnel`, the first signed `fleet_config`, `heartbeat_interval_s`, `webhook_url`. `401` for any bad token, `409` if the VM is already registered, `422` for unacceptable facts. | §5.3, §5.4; `cpkit.Registrar` |
| `POST {u}/api/agents/{agent_id}/heartbeat` | Liveness, version, `applied_generation`, capacity summary, `deployments` (`total`, `running`, `degraded`), and `host_restart` while the host needs a restart (§18.6). Reply `200`/`204`; optionally `{"latest_generation": N}` to trigger an immediate config pull. | §5.3; `cpkit.HeartbeatHandler` |
| `GET {u}/api/agents/{agent_id}/config` | The current signed fleet-config bundle for that agent, with `ETag`; `304` when unchanged. | §5.3, §17; `cpkit.ConfigHandler` |
| `POST <webhook_url>` *(optional)* | Signed event batches `{agent_id, events[]}`; at-least-once, dedupe by `(agent_id, seq)`; `2xx` acknowledges. | §15.3; `cpkit.VerifyWebhook`, `cpkit.SeqDeduper` |
| `POST <metrics_url>` *(optional)* | Signed metrics batches. | §15.2 |

## What the CP is responsible for

- **Keys:** CP signing keys (ids and roles) and client-certificate pins, delivered at registration and in every fleet bundle; rotation by overlap (§4.1, §18.3). A backup recipient key, plus an offline recovery key (§16.1).
- **The core:** WireGuard hub on a stable endpoint, one peer file per agent (§4.3); remove it on decommission.
- **Setup codes and provisioning:** issue codes, render cloud-init, bind tokens to VM records (README *Deploying agents to new VMs*).
- **Fleet config:** increasing generations, signed over the canonical JSON you send (§17.1); push with `PUT /v1/agent/config`, serve for pull, watch `applied_generation`.
- **Feature gates:** enable `feature_flags` (`exec`, `allow_setuid`, `nested_containers`, `image_builds`) only on agents whose `capabilities` show the operator allowed them; request `allow_setuid` / `profile: "nested"` / `profile: "builder"` per service in the overlay, never in compose (§12.5).
- **Host restarts** *(optional)*: set `host_restarts` in the fleet config to allow planned restarts, tell the affected organizations when a heartbeat or `host.restart_scheduled` announces one, and pass a delay on with `PUT /v1/agent/host-restart` up to `latest_at`. Without an answer the restart happens as planned (§18.6).
- **Desired state:** deployment specs, tenant secrets (sealed per agent, §8), routing table `hostname → (tunnel_ip, host_port)` (§13), custom-domain ownership checks, public L4 port allocations.
- **Reconciliation:** idempotency keys, operation tracking, event cursors, periodic re-listing (§19).
- **Backups:** targets and recipients, unwrapping data keys and re-sealing them for restores (§16).

## Verifying your implementation

- Language-neutral vectors: `docs/spec/testvectors/` (signing, sealing, fleet signing, backup format, setup codes), generated from the agent's code.
- `fakecp/` is a complete minimal CP used by the VM end-to-end suite.
- `docs/api/openapi.yaml` lists every agent route; `pkg/client.RouteTable` is checked against the server's routes in both directions.

## Versioning

The agent API is versioned in the path (`/v1`); `GET /v1/agent/info` lists `api_versions`. Within `v1` only optional fields and new endpoints are added.
