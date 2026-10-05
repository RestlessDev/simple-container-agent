# API contract: the API guide (`simple-container-agent-docs/spec/api-documentation.md`) is the wire contract

**Status: binding for every task in this sprint.**

The API guide (`simple-container-agent-docs/spec/api-documentation.md`, the "API guide") defines everything that crosses a process boundary: the agent's `/v1` API, the agent→CP endpoints (`/api/agents/...`), setup codes, heartbeats, fleet config, webhooks, sealed values, backup manifests, error codes and event types. The specification (`simple-container-agent-docs/spec/simple-container-agent.md`) explains design intent; **where the API guide and a task file disagree, the API guide wins** and the task file is wrong.

## Rules

1. **Never invent or rename a wire name.** Path, method, field, header, error code, event type, state string, query parameter: if it is visible to a control plane, it must appear in the API guide with exactly that spelling. `pkg/apitypes` (task 05) mirrors the guide one-to-one.
2. **If a task needs something the guide does not define**, stop (use the *Blocked* protocol in `CONVENTIONS.md`), propose a guide change (a small PR to `api-documentation.md` with the new field/endpoint, an example, and the error cases), and only then implement. Do not "just add" a field.
3. **Guide changes are API changes.** Within `v1` you may add optional request fields, response fields and endpoints; you may not rename, remove, retype or change the meaning of existing ones. Update `docs/api/openapi.yaml` (task 47) and the golden fixtures in `pkg/apitypes/testdata` in the same commit.
4. **Examples in the guide are test fixtures.** Task 05 copies them into `testdata/` and asserts they decode and validate; the signing example in guide §7.2 is a known-answer test for task 06; the sealed-value and manifest formats have frozen vectors (tasks 07, 43).
5. Internal-only details (SQLite schema, Podman calls, nft rules) are **not** part of the contract and may follow the task files.

## Where each part of the contract is implemented

| Guide section | Implemented by |
|---|---|
| §5 registration, `/api/agents/*` (agent side) | 36 (agent), 40 (`pkg/cpkit` CP side), 41 (`fakecp`) |
| §5.1 setup code `sca1.<base64url JSON>` | 05 (type + codec), 36, 40, 41, 42 |
| §6 WireGuard, `GET /agent/wireguard` | 30, 26 (endpoint), 40 (sidecar) |
| §7 mTLS, request signing, roles | 06, 09, 10 |
| §8 sealed secrets and AAD strings | 07 (primitive), 21/36/44/45 (callers) |
| §9 conventions: idempotency, operations, errors, pagination | 02 (`apierr`), 11, 25 |
| §10 `/agent/*` | 26 (`info`, `health`, `capacity`, `wireguard`, `logs`, `rotate-key`, `decommission`), 37 (`network`, `config`), 35 (`webhooks`), 44 (`backup-targets`), 46 (`upgrade`) |
| §11 deployments incl. dry run, hostnames, exec | 25 (create/read/update/patch/redeploy/hostnames/validate), 26 (start/stop/restart/delete/exec) |
| §12 compose policy and rule ids | 16, 17 |
| §14 capacity | 20, 26 |
| §15.1 logs, §15.3 events, webhooks | 34, 35 |
| §15.2 metrics, Prometheus | 32, 33 |
| §16 backups, manifest, restore | 43, 44, 45 |
| §17 fleet config, proxy groups | 37 (agent), 40 (`pkg/cpkit` signer), 28/29 (firewall) |
| §18 upgrade/rotation/decommission | 46, 26, 37 |
| §20 error codes | 02 (constants), all handlers |

## Reconciliation table: names the earlier task drafts used → contract names

The task files were revised to match; this table is the checklist if you find a leftover.

| Area | Superseded | Contract |
|---|---|---|
| Deployment id field | `id` | `deployment_id` |
| Secrets in a create request | `sealed_secrets` | `env_secret: {"sealed": {v,enc,ct}}` |
| Agent info | `GET /v1/agent` | `GET /v1/agent/info` |
| Capacity | `GET /v1/capacity` | `GET /v1/agent/capacity` |
| Liveness | unauthenticated `/healthz` | **none**: `GET /v1/agent/health` is signed like everything else |
| Capacity errors | `capacity_memory`, `capacity_cpu`, `capacity_disk`, `capacity_ports`, `capacity_deployments`, `capacity_unbounded` | `insufficient_capacity` with `details.resource` = `memory`, `cpu`, `disk`, `ports`, `deployments`; disk pressure = `host_disk_low`; unbounded memory = `400 invalid_request` |
| Post-deploy | single object with `command`, `timeout_sec`, `on_failure: fail|warn` | array of `{service, script, timeout_s, on_failure: fail_deployment|ignore, run: once|every_start}`; script runs via `sh -c` |
| Stop body | `timeout_sec` | `timeout_s` |
| Delete option | `RemoveImages` / `purge_backups` | `?purge_volumes=true` (default true) |
| Metrics | `/v1/metrics/host/history?since&step`, 1 h ring | `?from&to&resolution=60s`; 5 s samples; 24 h at 5 s then 1 min for 7 days, persisted in SQLite; plus `/v1/metrics/deployments`, `/v1/deployments/{id}/metrics[/history]`, `/v1/metrics/prometheus`, `/v1/metrics/stream` (SSE) |
| Log line JSON | `{"t","s","m","svc"}` | `{"ts","service","stream","line"}`; SSE with `Accept: text/event-stream` |
| Event JSON | `{seq,ts,...}` | `{"seq","type","time","deployment_id","service","data"}` |
| Event types | `container.died`, `oom_killed`, `crashlooping`, `operation.finished` etc. | `deployment.created|state_changed|deleted|ports_changed`, `operation.finished`, `service.started|died|oom|unhealthy|crashloop`, `quota.exceeded`, `host.disk_low`, `backup.completed|failed`, `config.applied`, `agent.upgraded` |
| Registration | `POST /v1/agents/register`, `setup_code`, `agent_public_keys`, `wireguard{}` | `POST {u}/api/agents/register` with the body in guide §5.3 (`token`, `agent`, `public_keys{sign,enc,wg,tls_spki}`, `labels`, `facts`) |
| Setup code | `ABCD-EFGH-1234` | `sca1.` + base64url(JSON `{u,t,p,l,v}`); token `t` is 256-bit |
| Heartbeat | `heartbeat_url`, `heartbeat_interval_sec`, response `commands` | `POST {u}/api/agents/{id}/heartbeat`; `heartbeat_interval_s`; response may carry `latest_generation` |
| Fleet push | `PUT /v1/fleet/proxy-groups`, per-protocol `tcp`/`udp` lists | `PUT /v1/agent/config` (full bundle) and `PUT /v1/agent/network` (groups only); bundle per guide §17.1 (`proxy_groups: {name: [ {name, wg_public_key, tunnel_ip, api?} | {cidr} | {host} ]}`, `signed_by`, `signature`) |
| Fleet pull | `GET <cp>/v1/agents/{id}/proxy-groups` | `GET {u}/api/agents/{id}/config` (ETag, `304`) |
| Restore | `POST /v1/restores`, `new_deployment_id` | `POST /v1/deployments` with `restore_from` (guide §16.6); verify = `POST /v1/deployments/{id}/backups/verify` |
| Backup recipients | list of base64 strings | `[{"kid","pub"}]`; always plus the local recovery key |
| Backup id | `20260921T031500Z-<hex>` | `2026-09-20T03-00-00Z` (UTC, colons replaced by `-`; add `-2`, `-3` on collision within a second) |
| Backup layout | one `.tar.zst.enc` object per volume, signed manifest | chunked parts `volumes/<name>.tar.zst.enc.000…`, `spec.json.enc`, `secrets.json.enc`, manifest authenticated by a MAC keyed from the data key (guide §16.2). SPEC-AMENDMENT A3 is **withdrawn**. |
| Self-update | `POST /v1/agent/update` | `POST /v1/agent/upgrade` with `{version, url, sha256, signature}` |
| Default host-port range | `32000-39999` | `20000-39999` (guide §13.1) |
| List responses | bare arrays | `{"items":[...],"next":<cursor|null>}` |

## Canonical error codes

Task 02 defines these as constants in `internal/apierr`; handlers may use **only** these (add one only through rule 2). HTTP status in parentheses.

`invalid_body` (400), `invalid_request` (400), `invalid_compose` (400), `invalid_idempotency_key` (400), `id_mismatch` (400), `unauthorized` (401), `forbidden` (403), `not_found` (404), `deployment_exists` (409), `insufficient_capacity` (409), `host_disk_low` (409), `operation_in_progress` (409), `idempotency_key_reused` (409), `conflict` (409), `port_unavailable` (409), `stale_generation` (409), `backup_in_progress` (409), `payload_too_large` (413), `policy_violation` (422), `image_pull_failed` (422), `post_deploy_failed` (422), `invalid_config` (422), `invalid_sealed_value` (422), `backup_verification_failed` (422), `rate_limited` (429), `internal` (500), `not_ready` (503).

`unauthorized` carries `details.reason` in {`signature`, `stale`, `replayed`} only.

## Definition of done for every endpoint task

- Handler tests assert the **exact JSON** of success and error responses against golden files copied from (or extended from) the guide's examples.
- The route appears in `apiserver.Routes()` (used by the SDK contract test in task 39 and the OpenAPI coverage test in task 47).
- Role requirement matches the guide's endpoint table.
