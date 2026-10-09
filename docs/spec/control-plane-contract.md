# Control-Plane Contract

The agent-facing contract a control plane (CP) must implement so an
agent can register and stay in sync (spec §10, expanded from the summary
table there). One agent binary serves many different CPs; which CP it
works for is decided at first boot from the setup code, not at compile
time (spec §4).

## Channel model

- Agent → CP traffic: HTTPS (the CP's own hostnames), signed as described
  in spec §3.3 (message-level protection) — the agent signs registration
  and heartbeat requests with its per-host key.
- CP → Agent traffic: the whole `/v1` agent API (§5), carried over the
  WireGuard tunnel to `https://<agent_tunnel_ip>:8443`. The tunnel
  admits only the core's identity, so tenant traffic can't reach a
  container without passing the proxy (spec §10.1).

## Endpoints the CP must serve

| Direction | Endpoint | Purpose |
|---|---|---|
| Agent → CP | `POST /api/agents/register` | Exchange setup token and agent public keys (incl. WireGuard) for identity, tunnel address, fleet config, and CP keys. Request body is the setup code (`sca1.…`); the CP allocates the overlay IP. |
| Agent → CP | `POST /api/agents/{id}/heartbeat` | Liveness, versions, applied generation, capacity. |
| Agent → CP | `GET /api/agents/{id}/config` | Pull the signed fleet config bundle (spec §8); supports ETag so the agent can skip unchanged bundles. |
| Agent → CP | `POST <webhook_url>` | Signed event delivery, optional (§5.5). |
| Agent → CP | `POST <metrics_url>` | Metrics push, optional (§5.4). |
| CP → Agent | `/v1/*` via the tunnel | All commands (§5): deployments, logs, metrics, backups, hostnames, secrets, agent lifecycle. |

Reference server helpers live in `pkg/cpkit` (register/heartbeat/config
handlers, overlay IP allocation, WireGuard peer management for the
`scagent-wg` sidecar) and the Go client in `pkg/client` (request
signing, HPKE sealing, typed API client, setup-code generation, fleet
config signing, proxy-list management, WireGuard peer-config generation).
The in-repo `cmd/fakecp` implements the whole register/heartbeat/config
surface and is used by the e2e suite.

## What the CP should do (spec §8.3)

- Own the deployment specs, tenant data, and routing table
  (`hostname → (agent tunnel_ip, host_port)`).
- Push a signed **fleet config bundle** (§8.1): allowed/safe compose
  keys, caps, resource caps, quota limits, hostname patterns, clock
  skew allowance, backup schedule, endpoint-pinning overrides.
- React to agent-reported events (deploy, delete, hostname change,
  `ports_changed`, health) to rebuild proxy configuration dynamically.
- Reconcile drift after a restart (startup sync + periodic sync), and
  re-register lost agents.
- Verify ownership of custom domains before adding them to a
  deployment's hostnames (§10.1).
- Keep public L4 port allocations (`32000–32999`) stable for the life of
  a deployment; users' connection strings must not change.

## Versioning and compatibility

- API versioned in the agent path (`/v1`); supported versions listed in
  `GET /v1/agent/info`.
- The contract endpoints are intentionally small so a new app can become
  a CP in a few dozen lines; the Go client (`pkg/client`) and server
  helpers (`pkg/cpkit`) are the reference implementations, and the
  OpenAPI spec (`docs/api/openapi.yaml`) is the wire contract. Cross-
  language test vectors in `docs/spec/testvectors/` are planned for a
  future sprint.
