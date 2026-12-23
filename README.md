# Simple Container Agent

A single Go binary (`scagent`) that runs on a dedicated Linux VM and manages Podman containers (compose-style stacks) on behalf of a **control plane** (CP): your web app, platform or service that deploys and manages containers on many such VMs. The agent enforces resource limits, publishes container ports over an encrypted WireGuard tunnel, manages the VM firewall, backs up and restores deployments, and reports logs, metrics, capacity and lifecycle events.

**Status:** `v0.1` release candidate (pre-1.0). API `v1`. Everything described in this README is implemented unless it is listed under [Implementation status](#implementation-status-v01).

## Start here

This README is the complete integration reference. If you are building a control plane, read it in this order:

1. [Architecture in one minute](#architecture-in-one-minute) — what runs where.
2. [Deploying agents to new VMs](#deploying-agents-to-new-vms) — keys, releases, cloud-init, verification.
3. [Implementation status (v0.1)](#implementation-status-v01) — what is not built yet, so you don't build on it.
4. The [API and Integration Guide](#api-and-integration-guide) below — every endpoint, payload, error and event (sections 1–22).

Supporting material, all in this repository:

| Path | What it is |
|---|---|
| [`docs/api/openapi.yaml`](docs/api/openapi.yaml) | OpenAPI 3.1 description of every agent route (kept in sync with the server's route table by a test). |
| [`docs/spec/testvectors/`](docs/spec/testvectors/) | Language-neutral test vectors generated from the agent's own code: request signing, sealed secrets, fleet-config signing, backup format, setup codes. Implement against these first. |
| [`docs/spec/control-plane-contract.md`](docs/spec/control-plane-contract.md) | The short list of what a CP must implement. |
| [`docs/spec/compose-support.md`](docs/spec/compose-support.md) | The authoritative compose key matrix and policy rule ids. |
| [`docs/spec/simple-container-agent.md`](docs/spec/simple-container-agent.md) | The design specification (the *why*). |
| [`docs/deploy/install.md`](docs/deploy/install.md) | Installer reference: every step, flag and environment variable. |
| [`docs/guides/`](docs/guides/) | Operator guide, CP integration notes, migration, security model, troubleshooting, development. |
| [`docs/releasing.md`](docs/releasing.md) | How releases are built and signed (you need a release before you can install agents). |
| [`pkg/client`](pkg/client), [`pkg/client/helpers`](pkg/client/helpers), [`pkg/cpkit`](pkg/cpkit), [`pkg/apitypes`](pkg/apitypes) | Go SDK (every endpoint, signing, pinning), sealing/fleet-signing helpers, CP-side helpers (setup codes, WireGuard peer files, overlay allocation), and the shared wire types. |
| [`pkg/compose`](pkg/compose) | The agent's compose parser and policy as a public package: lint compose files exactly as an agent would, without one ([§12](#12-compose-support-and-policy)). |
| [`cmd/scactl`](cmd/scactl) | A CLI over the SDK (`scactl info`, `deploy`, `backup …`, …) — handy for debugging your integration. |
| [`fakecp`](fakecp) | A minimal fake control plane used by the test harness; a working reference for the agent → CP endpoints. |

## Architecture in one minute

```
 your CP (+ reverse proxy) ── WireGuard sidecar ("core") ◄──── UDP 51820 ──── agent VM 1 … N
          │  HTTPS (public URL)                                                │
          └◄──────────── register / heartbeat / config pull (agent → CP) ──────┘
```

- Every agent VM dials **out** to your core's WireGuard endpoint; agent VMs need **no inbound ports**.
- Your CP calls the agent API at `https://<agent tunnel IP>:8443/v1/...` **through the tunnel**, with mutual TLS (pinned keys, no CA) and an Ed25519 signature on every request ([§7](#7-authentication-and-request-signing)).
- The agent calls your CP's public HTTPS URL for registration, heartbeats and config pulls ([§5.3](#53-the-agent--cp-endpoints-you-implement)).
- Tenant traffic flows proxy → tunnel → `<tunnel IP>:<host port>` → container ([§13](#13-ports-hostnames-and-routing-traffic-to-containers)).

## Deploying agents to new VMs

The agent binary is generic: nothing about your CP is compiled in. A VM becomes *your* agent when it runs the installer with a **setup code** your CP issued. Today you hand an operator the cloud-init below; later your CP can call a cloud provider's API with exactly the same user-data (see [Automating with a cloud API](#automating-with-a-cloud-api)).

### One-time preparation (per CP environment)

1. **Make an agent release reachable over HTTPS.** VMs download the installer bundle and the binary from a *release location*: a directory that serves these files (all produced by the release pipeline, see [`docs/releasing.md`](docs/releasing.md)):

   | File | Purpose |
   |---|---|
   | `install.sh` | The installer entry point (fetched by `curl … \| sh`). |
   | `scagent-installer.tar.gz` | The installer bundle (`install.sh`, `lib.sh`, systemd units, config templates). `install.sh` downloads it when piped into `sh`. |
   | `scagent_linux_amd64.tar.gz`, `scagent_linux_arm64.tar.gz` | The agent binary per architecture. |
   | `SHA256SUMS` | Checksums of the three tarballs; the installer refuses anything that does not match. |

   Two ways to provide it:
   - **GitHub Releases** (default when `--release-base` is not given): pushing a `v*` tag runs `.github/workflows/release.yml`, which builds, signs and publishes all of the above. URLs: `https://github.com/RestlessDev/simple-container-agent/releases/download/v<version>/<file>` (or `…/releases/latest/download/<file>`). **This only works while the repository is public**; VMs download anonymously.
   - **Self-hosted** (works with a private repository): run `hack/relwrap <version> linux amd64` and `hack/relwrap <version> linux arm64` (set `SCA_RELEASE_KEY` to sign for self-update), then serve `dist/releases/<version>/` over HTTPS — from your CP, an object-store bucket, or a CDN — and pass that URL as `--release-base`. Plain HTTP is refused.

   Before the first real release, generate the **release signing key** (`go run ./hack/sign-release keygen`), commit its public half to `internal/selfupdate/release-key.pub` and keep the private half as the `SCA_RELEASE_KEY` secret: agents verify every self-update ([§18.1](#181-upgrades)) against the key compiled into them, and the repository's placeholder key rejects all upgrades. Installing does not depend on it.

2. **Generate the CP keys** ([§4.1](#41-cp-keys)): an Ed25519 signing key and a client TLS certificate (the same key may serve both). `scactl keygen --dir <dir>` writes `client.crt`, `client.key` and `sign.key` and prints the public key, or use OpenSSL / your language's crypto library. Give the key an id (e.g. `k1`) and role `admin`; add a separate `read-only` key for monitoring. These go into every registration response and fleet-config bundle.

3. **Run the core** (your CP + reverse proxy + the `ghcr.io/restlessdev/scagent-wg` WireGuard sidecar) on a stable public address with UDP `51820` open ([§4.2](#42-overlay-addressing-and-the-core-endpoint), [§4.3](#43-the-core-deployment-and-the-wireguard-sidecar)).

4. **Implement the three agent → CP endpoints** ([§5.3](#53-the-agent--cp-endpoints-you-implement)): `POST /api/agents/register`, `POST /api/agents/{agent_id}/heartbeat`, `GET /api/agents/{agent_id}/config`. On registration you validate the one-time token, allocate a tunnel IP, write the agent's WireGuard peer file on the core, and return the CP keys, tunnel address and a signed fleet config. `fakecp/` is a compact working example; `pkg/cpkit` has the overlay allocator, peer-file writer, setup-code store and fleet-config signer.

### Per VM

1. **Create a VM record and a setup code** ([§5.1](#51-setup-codes)): `sca1.` + base64url of `{"u": "<your CP base URL>", "t": "<256-bit one-time token>", "p": "<optional sha256 pin of your CP's TLS cert>", "l": {<labels>}}`. Store only a hash of the token, single use, short-lived (1 hour is the default in `pkg/cpkit`). `apitypes.EncodeSetupCode` builds the string in Go; `docs/spec/testvectors/setup_code.json` has a vector.

2. **Create the VM** with these properties:
   - Ubuntu 24.04 LTS or Debian 12 (amd64 or arm64), systemd, cgroup v2, kernel ≥ 5.10, ≥ 2 GiB RAM, Podman ≥ 4.9 available from the distribution (Ubuntu 22.04's Podman is too old).
   - Recommended: an **attached, empty data disk** for container storage. The installer formats it XFS with project quotas and mounts it at `/var/lib/scagent`. Without one it creates a loopback XFS image (4 GiB by default, `SCA_LOOP_SIZE`); with `--no-data-disk` it uses the root filesystem and disk quotas are unavailable (`disk_quota: false` in `GET /v1/agent/info`).
   - Outbound access (no inbound access is needed): HTTPS to your CP URL, the release location, the distribution's package mirrors and the container registries your tenants use; UDP to your core endpoint (`51820`).
   - The user-data below.

3. **User-data** (cloud-init). Your CP renders this per VM; replace the release URL, the SSH CIDR and the setup code:

   ```yaml
   #cloud-config
   package_update: true
   packages: [curl, ca-certificates]
   runcmd:
     - [ sh, -c, "curl -fsSL https://releases.example.com/scagent/0.1.0/install.sh | SCA_ADMIN_SSH_CIDRS='203.0.113.0/24' sh -s -- --release-base https://releases.example.com/scagent/0.1.0 --yes --setup-code 'sca1.eyJ1…'" ]
   ```

   With GitHub Releases, use `https://github.com/RestlessDev/simple-container-agent/releases/download/v0.1.0/install.sh` and `--version 0.1.0` instead of `--release-base`.

   What each part does:
   - `curl … | sh -s -- …`: `install.sh` notices it is not running from an unpacked bundle, downloads `scagent-installer.tar.gz` from the same release location, verifies it against `SHA256SUMS`, and re-runs itself from there. Every step is wrapped in functions, so a truncated download executes nothing.
   - `--yes`: consent to **format the empty data disk** the installer detects. cloud-init has no terminal, so without `--yes` (or an explicit `--data-device /dev/…`) the installer stops rather than format a disk. It never formats a disk that already has a filesystem, the root disk, or a mounted disk.
   - `SCA_ADMIN_SSH_CIDRS`: comma-separated CIDRs that may still reach SSH once the agent applies its **default-deny firewall** (immediately after registration). **Leave it empty and SSH is closed for good** (console access only). Set it to your operator network or bastion.
   - `--enable-features allow_setuid,image_builds` (or `SCA_FEATURES`), not shown above: turns on the named local features in the new `config.yaml`, so your CP can use them without anyone editing the VM ([§5.2](#52-provisioning-a-vm)).
   - `--setup-code`: the code from step 1. It is written to `/etc/scagent/setup-code` (mode `0600`) and deleted after a successful registration. The code is a secret: deliver user-data only through your provider's API, never by email or chat.

   Other installer flags (`install.sh --help`): `--version V`, `--release-base URL`, `--data-device DEV`, `--no-data-disk`, `--cp-url URL --token T [--cp-pin sha256:…]` (instead of a setup code), `--enable-features LIST`, `--no-register`, `--dry-run`, `--no-auto-updates`, `--allow-old-podman`, `--allow-insecure-cp` (development only). Each flag has an `SCA_*` environment equivalent (`SCA_SETUP_CODE`, `SCA_VERSION`, `SCA_RELEASE_BASE`, `SCA_DATA_DEVICE`, `SCA_YES=1`, …).

4. **What the installer does**, in order: preflight (root, systemd, architecture, kernel, cgroup v2, RAM, clock) → `apt-get update` and install Podman, nftables, WireGuard tools, XFS tools → storage (data disk / loopback / root) → Podman configuration, subordinate UID/GID range for user namespaces → kernel settings and the WireGuard module → download and verify the agent binary into `/usr/local/bin/scagent` → `/etc/scagent/config.yaml` (never overwritten if present) → systemd units `scagent.service`, `scagent-firewall.service`, `scagent-update.service` → **registration** (`scagent register`) → start the services → `scagent doctor` (the installer fails if any check fails). Output goes to `/var/log/cloud-init-output.log`.

5. **Registration and verification.** During registration the agent calls `POST {u}/api/agents/register`; your CP allocates the tunnel IP, writes the peer file and answers with the CP keys and the first fleet config ([§5.4](#54-what-registration-does-step-by-step)). The agent then applies its firewall, brings up `wg-sca`, dials your core, and starts its API on `https://<tunnel_ip>:8443`. Your CP should then:
   - call `GET /v1/agent/info` over the tunnel and check that `public_keys.tls_spki`, `public_keys.sign` and `public_keys.enc` equal what the agent registered;
   - check `GET /v1/agent/health` is `ok` and capabilities fit what you will place there (`disk_quota`, …);
   - mark the agent active. Heartbeats (`POST /api/agents/{id}/heartbeat`, every 30 s by default) keep arriving outside the tunnel.

   If registration fails, the installer exits non-zero and the setup code is kept on disk; issue a new code if the old one was consumed. `scagent doctor` on the VM prints each check.

6. **Local configuration** lives in `/etc/scagent/config.yaml` and is **not** changeable by your CP ([§18.2](#182-local-configuration-vs-remote-configuration)). Keys an operator commonly sets: `firewall.admin_ssh_cidrs`, `features.exec` (allow `exec` at all), `features.registry_allowlist`, `limits.max_deployments`, `limits.overcommit.{cpu,memory,disk}`, `limits.reserve_memory`, `ports.range`, `disk.low_free_percent`, `backup.recovery_public_key` (an offline X25519 key added to every backup), `backup.staging_dir`, `backup.bandwidth_limit`, `backup.allow_insecure_endpoint`, `wireguard.allow_direct`, `firewall.allow_broad_cidrs`. Validate edits with `scagent config check` and apply with `systemctl restart scagent` (containers keep running).

### Automating with a cloud API

The same flow works unattended; your CP replaces the operator:

1. Create the VM record and setup code (store the token hash, expiry, and the labels you will expect).
2. Call the provider API with the rendered user-data, the image (Ubuntu 24.04 / Debian 12), the instance size, and an empty attached volume (DigitalOcean `user_data` + a volume, AWS `UserData` (base64) + an EBS volume, Hetzner `user_data` + a volume, GCP `metadata.user-data` + a persistent disk). No inbound firewall rules are needed beyond optional SSH from `SCA_ADMIN_SSH_CIDRS`.
3. Record the provider's instance id. At registration, compare it with `agent.cloud_instance_id` in the request (and the public IP with `facts.public_ips`) before accepting the token — this binds the token to the VM you created ([§5.1](#51-setup-codes)).
4. Wait for the registration call (time out after, e.g., 15 minutes and destroy the VM if it never registers), then verify as in step 5 above.
5. To retire an agent: `POST /v1/agent/decommission` with `{"confirm": "<agent_id>"}`, remove its peer file from the core, then destroy the VM through the provider API.

Never bake a *registered* VM into an image: identity keys are created on first start and the agent refuses to start if its machine or instance id changes ([§5.5](#55-identity-cloning-and-re-registration)). Baking an image with the installer's packages pre-installed (but not registered) is fine and speeds up provisioning.

## Implementation status (v0.1)

Everything in the API guide below is implemented, with these exceptions. Do not build features on them yet:

| Area | Status in v0.1 |
|---|---|
| Disk quotas | Volume quotas are XFS project quotas on each volume's directory: `volumes.<name>.quota_bytes` gives a volume its own limit (resizable with `PATCH`), `resources.disk_quota_bytes` is one limit shared by the stack's other named volumes, and `quota.exceeded` fires when a limit is reached. Per-service writable-layer quotas (`layer_quota_bytes`) are accepted but **not enforced**. The live-VM quota scenario (e2e scenario 5) must be re-run after the storage fix. |
| Nested-containers profile, `allow_setuid`, `shm_size`, backup hooks (v0.2) | Implemented and unit-tested; on VMs, everything but running containers inside a `nested` service works. Nested `podman run` **fails** on Ubuntu 24.04 and Debian 12 with the default settings (Podman's AppArmor profile and seccomp block it). To build and push images inside a container use the `builder` profile, which needs none of that ([§12.5](#125-confinement-profiles-nested-containers-and-setuid)). |
| Backup `retain` | A **count** only (no age-based retention); applied after scheduled backups. |
| Incremental backups | Not available (planned). |
| Verification | The full VM test matrix (Ubuntu 24.04 + Debian 12, data disk + loopback) and an install from a tagged GitHub release on a real cloud VM are still to be run for the `v0.1.0` tag. |

## Building and testing

Requires Go 1.25+ and `make`.

```bash
make build    # build cmd/* (scagent, scactl, scagent-wg, fakecp) into dist/
make test     # unit tests
make check    # fmt-check, vet, lint (if golangci-lint is installed), race tests, shell syntax
```

`scagent` subcommands: `run` (the daemon, started by systemd), `register`, `doctor`, `config check`, `admin-key`, `update`, `version`. The VM harness (`dev/vm-test.sh`, libvirt/QEMU + cloud-init) runs integration and end-to-end tests: `make vm-up`, `make vm-test`, `make vm-integration`, `make vm-e2e`, `make vm-down` (see [`docs/guides/development.md`](docs/guides/development.md)).

## Repository layout

`cmd/` (binaries), `internal/` (implementation), `pkg/` (public Go packages: `apitypes`, `client`, `client/helpers`, `cpkit`), `install/` (installer, systemd units, templates), `images/scagent-wg/` (the sidecar image), `fakecp/` (reference fake CP), `hack/` (release tooling, test-vector generator), `test/e2e/` (VM end-to-end suite), `docs/` (this documentation set).

## License

Apache-2.0. See [LICENSE](LICENSE).

---

# API and Integration Guide

**Audience:** developers building a control plane (CP) — a web app, platform, or service — that deploys and manages containers on VMs running `simple-container-agent`.
**Applies to:** agent API `v1`, specification draft 0.5 (`docs/spec/simple-container-agent.md`). The specification explains *why*; this guide explains *how to integrate*. For anything a CP can observe on the wire (paths, fields, codes, events, formats), **this guide is authoritative**; report any difference from the agent's behavior as a bug.
**License:** Apache-2.0.

---

## Contents

1. [What you are integrating with](#1-what-you-are-integrating-with)
2. [Core concepts](#2-core-concepts)
3. [Integration checklist](#3-integration-checklist)
4. [Preparing the control plane](#4-preparing-the-control-plane)
5. [Registering an agent](#5-registering-an-agent)
6. [Reaching the agent over WireGuard](#6-reaching-the-agent-over-wireguard)
7. [Authentication and request signing](#7-authentication-and-request-signing)
8. [Sealed secrets](#8-sealed-secrets)
9. [API conventions](#9-api-conventions)
10. [Endpoint reference: agent](#10-endpoint-reference-agent)
11. [Endpoint reference: deployments](#11-endpoint-reference-deployments)
12. [Compose support and policy](#12-compose-support-and-policy)
13. [Ports, hostnames and routing traffic to containers](#13-ports-hostnames-and-routing-traffic-to-containers)
14. [Capacity and admission control](#14-capacity-and-admission-control)
15. [Logs, metrics and events](#15-logs-metrics-and-events)
16. [Backups, restore and migration](#16-backups-restore-and-migration)
17. [Fleet configuration and proxy groups](#17-fleet-configuration-and-proxy-groups)
18. [Operations: upgrades, rotation, decommission](#18-operations-upgrades-rotation-decommission)
19. [Reliability patterns for your control plane](#19-reliability-patterns-for-your-control-plane)
20. [Error reference](#20-error-reference)
21. [Worked examples](#21-worked-examples)
22. [Glossary](#22-glossary)

Conventions used below: JSON examples are abbreviated where noted; `…` inside a value means "elided". Timestamps are RFC 3339 UTC; sizes are bytes; CPU is millicores (1000 = one core). Field tables mark **required** fields; everything else is optional.

---

## 1. What you are integrating with

The agent is a single Go binary installed on a dedicated Linux VM. It manages Podman containers (compose-style stacks) on behalf of **your** control plane. Your CP sends declarative requests ("run this stack with these limits"); the agent makes the VM match, and reports what happened.

```
                   public internet                          your infrastructure
  end users ───► core deployment (CP + reverse proxy + WireGuard sidecar)
                        │   ▲
                        │   │  registration / heartbeat / config pull
   agent API calls      │   │  (HTTPS, agent → CP public URL, outbound only)
   and proxied traffic  │   │
   (encrypted tunnel)   ▼   │
              ┌──────────── WireGuard overlay (10.77.0.0/16) ───────────┐
              │                                                          │
        agent VM A (tunnel IP 10.77.0.7)              agent VM B (10.77.0.8)
        ├─ API   https://10.77.0.7:8443/v1            ├─ …
        ├─ published ports 10.77.0.7:20000-39999      └─ Podman containers
        └─ Podman containers (stacks)
```

What the agent does for you:

- **Runs compose stacks** with enforced memory, CPU, PID and disk limits, in isolated per-stack networks and user namespaces.
- **Publishes container ports** (HTTP, raw TCP, raw UDP) on stable host ports that are reachable **only** through your proxy, over an encrypted, source-authenticated tunnel.
- **Manages the VM firewall** (nftables) so tenants cannot reach the internet-facing side of the VM, each other, the cloud metadata service, or your overlay.
- **Reports** logs, metrics, capacity and lifecycle events.
- **Backs up and restores** deployments to S3-compatible storage with client-side encryption, which is also how you migrate a deployment between hosts.
- **Converges automatically**: crash-restarts, reboot recovery, orphan cleanup, and fleet-wide proxy-list updates.

What the agent deliberately does **not** do: DNS, tenant TLS certificates, HTTP routing, user accounts, billing, scheduling across hosts, or building images. Those belong to your CP and proxy (see [§13](#13-ports-hostnames-and-routing-traffic-to-containers)).

**Trust model in one paragraph.** Your CP is fully trusted by the agent; nobody else is. The agent's API is not reachable from the internet at all in the default mode (it binds to the WireGuard tunnel address). Even inside the tunnel, a caller needs (1) a TLS client certificate whose key is pinned on the agent, and (2) an Ed25519 signature over every request from a pinned CP key. Secrets travel encrypted to the agent's own public key, so they are opaque to logs and intermediaries.

---

## 2. Core concepts

| Term | Meaning |
|---|---|
| **Control plane (CP)** | Your application. Creates setup codes, receives registrations, calls the agent API, manages the proxy. |
| **Agent** | The daemon on a VM. Identified by an `agent_id` assigned by the CP at registration. |
| **Core deployment** | Your CP, reverse proxy, and WireGuard sidecar, typically one Docker Compose deployment. It is the hub of the tunnel network. |
| **Overlay / tunnel IP** | Private addresses inside the WireGuard network (default `10.77.0.0/16`). Every agent and every core/proxy node has one. The agent API and all published container ports live on the agent's tunnel IP. |
| **Deployment** | One compose stack managed as a unit, identified by a `deployment_id` you choose (`^[a-z0-9][a-z0-9-]{0,62}$`). |
| **Service** | One entry under `services:` in the compose file (one container). |
| **Overlay spec (agent overlay)** | The JSON fields beside `compose` (`resources`, `services`, `volumes`, `hostnames`, `network`, `post_deploy`, `backup`) that the agent enforces on top of compose. Tenants cannot override them from inside their compose file. |
| **Published port** | A `ports:` entry. The agent allocates a **host port** for it and reports `host_ip:host_port`; your proxy connects there. |
| **Proxy group** | A named set of proxy identities allowed to reach published ports. Managed fleet-wide by the CP. |
| **Operation** | A record of a long-running request (deploy, backup, restore, …) that you can poll or wait on. |
| **Generation** | A monotonically increasing integer on fleet config. Agents apply only newer generations. |
| **Fleet config** | A CP-signed bundle: CP keys, proxy groups, WireGuard peers, backup targets, feature flags. |

### The lifecycle of a deployment

```
            POST /deployments
                  │ validate → admit → allocate ports → pull → create → start
                  ▼
   ┌────────► running ◄──────── start ────────┐
   │             │                            │
   │ redeploy /  │ stop                       │
   │ PUT / PATCH ▼                            │
   │          stopped ────────────────────────┘
   │             │  (disk + ports stay reserved)
   │             ▼
   └─────── DELETE ⇒ nothing left on the VM
   
   failed: a required step (image pull, health wait, post-deploy hook) failed;
           the stack is stopped and the error is on the deployment and its operation.
```

States reported on a deployment: `creating`, `running`, `stopped`, `updating`, `failed`, `deleting`. A failed update that could not be rolled back cleanly leaves the deployment `failed` with `last_error.details.rollback_failed: true`. `running` means the deployment is meant to run and its last operation succeeded; it does not promise that every container is up. `services_down` lists the services that should be running and are not (crashed, or still being started again after a host restart). A service that finished its work (exit code 0 without `restart: always`) is not listed. Treat a deployment as healthy when it is `running` **and** `services_down` is absent. Per-service states are Podman's container states (`created`, `running`, `paused`, `exited`, `stopped`, `dead`), with `stopped` reported for a service whose container does not exist; health is reported separately in `health`.

---

## 3. Integration checklist

Do these in order. Each item links to the section that explains it.

1. Generate the CP's **Ed25519 signing key** (and a TLS client certificate for it) — [§4.1](#41-cp-keys).
2. Choose an **overlay CIDR** and a WireGuard **core endpoint** on a stable public address — [§4.2](#42-overlay-addressing-and-the-core-endpoint).
3. Run the **core deployment** with the WireGuard sidecar — [§4.3](#43-the-core-deployment-and-the-wireguard-sidecar).
4. Implement the three **agent → CP endpoints**: `register`, `heartbeat`, `config` — [§5.3](#53-the-agent--cp-endpoints-you-implement).
5. Implement **setup-code issuance** and put the code into the VM's user-data — [§5.1](#51-setup-codes), [§5.2](#52-provisioning-a-vm).
6. On registration: allocate a tunnel IP, write the WireGuard peer, return fleet config — [§5.4](#54-what-registration-does-step-by-step).
7. Verify the agent with `GET /v1/agent/info` over the tunnel — [§6.3](#63-verifying-connectivity).
8. Implement **request signing** — [§7](#7-authentication-and-request-signing) — and **secret sealing** — [§8](#8-sealed-secrets). (Use the Go SDK `pkg/client` if you can.)
9. Create deployments and store the returned **ports** in your routing table — [§11](#11-endpoint-reference-deployments), [§13](#13-ports-hostnames-and-routing-traffic-to-containers).
10. Handle **capacity errors** and design placement — [§14](#14-capacity-and-admission-control).
11. Consume **events/webhooks**, and reconcile after restarts — [§15.3](#153-events), [§19](#19-reliability-patterns-for-your-control-plane).
12. Publish **fleet config** and manage proxy groups — [§17](#17-fleet-configuration-and-proxy-groups).
13. Configure **backups** and rehearse migration — [§16](#16-backups-restore-and-migration).

**Language support.** A Go SDK (`pkg/client`, with sealing and fleet-signing helpers in `pkg/client/helpers`) and a CP helper library (`pkg/cpkit`) implement everything in this guide. Any other language can integrate from this document, the OpenAPI 3.1 file (`docs/api/openapi.yaml`), and the published test vectors in `docs/spec/testvectors/` (`signing.json`, `sealed.json`, `fleet_config.json`, `backup.json`, `setup_code.json`), which are generated from the agent's own code and checked by its test suite. Implement the vectors first; almost every integration bug is a canonicalization or encoding mistake that the vectors catch.

---

## 4. Preparing the control plane

### 4.1 CP keys

You need, per CP (ideally per environment: staging and production get separate keys):

| Key | Type | Purpose | Who holds the private half |
|---|---|---|---|
| **CP signing key** | Ed25519 | Signs every API request to agents and every fleet-config bundle. Pinned by agents. | CP only |
| **CP client TLS certificate** | Ed25519 self-signed cert (a certificate over the same or a separate key) | Presented as a client certificate in the mTLS handshake. Agents pin its public key. | CP only |
| **Backup recipient key** *(if you use backups)* | X25519 | Unwraps backup data keys. | CP only, and a second **offline recovery** key held elsewhere |

Each pinned CP key has an **id** (a short string like `k1`) and a **role**: `admin` (all methods) or `read-only` (only `GET`/`HEAD`). A monitoring system should get its own `read-only` key.

Guidance:

- Keep private keys in a secrets manager or HSM-backed KMS if you can; the agent never sees them.
- Rotate by publishing the new key **alongside** the old one in fleet config, switching your signer, then removing the old one ([§18.3](#183-key-rotation)).
- Generate keys with any standard library. Example (OpenSSL 3):

```bash
openssl genpkey -algorithm ed25519 -out cp-sign.key
openssl pkey -in cp-sign.key -pubout -outform DER | tail -c 32 | base64   # raw 32-byte public key, base64
```

Public keys in JSON are **raw 32-byte Ed25519/X25519 keys, standard base64** unless a field says otherwise (SPKI pins are `sha256:<hex>`).

### 4.2 Overlay addressing and the core endpoint

Pick one **overlay CIDR** per app (default `10.77.0.0/16`). Your CP allocates one tunnel IP from it to each agent and to each core/proxy node (for example, the core takes `10.77.1.5`, agents count up from `10.77.0.1`).

Rules of thumb:

- It must not overlap networks the core's network namespace or an agent VM can already route to: your VPC or office subnets, VPNs, and custom Docker address pools. The default avoids Docker's usual pools, Podman's `10.88.0.0/16`, the agent's own container network pool `10.89.0.0/16`, and Google Cloud's `10.128.0.0/9` auto-mode range.
- Two different apps' fleets can both use the default, provided each core has its own network namespace (the sidecar pattern below).
- The agent **refuses to bring up its tunnel** if the overlay overlaps any local route or interface, and reports `overlay_conflict` at registration instead of silently misrouting.

The **core endpoint** is `host:port` (default port `51820/udp`) on a **stable public address**: an IP, or a DNS name that agents re-resolve every 60 seconds. Agents dial it, so agent VMs need no inbound ports at all.

### 4.3 The core deployment and the WireGuard sidecar

The reference core is one Docker Compose deployment with a WireGuard **sidecar** that owns the network namespace; your CP/proxy container joins that namespace so the API calls to agents and the proxied tenant traffic both ride the tunnel.

```yaml
services:
  wg:
    image: ghcr.io/restlessdev/scagent-wg:v0.1.0
    cap_add: [NET_ADMIN]                 # no --privileged, no /dev/net/tun
    volumes:
      - wgkeys:/var/lib/scagent-wg       # keypair; private key never leaves this volume
      - wgpeers:/etc/scagent-wg/peers.d  # peer files, hot-reloaded by the sidecar
    ports:
      - "80:80"
      - "443:443"
      - "51820:51820/udp"                # the endpoint agents dial
    restart: unless-stopped
  core:
    image: registry.example.com/myapp/core:latest   # your CP + reverse proxy
    network_mode: "service:wg"
    volumes:
      - wgkeys:/var/lib/scagent-wg:ro    # read public.key to publish the core's peer info
      - wgpeers:/etc/scagent-wg/peers.d  # your CP writes agent peers here
    depends_on: [wg]
volumes: { wgkeys: {}, wgpeers: {} }
```

Points that trip people up:

- **Published ports belong on the `wg` service**, because it owns the network namespace. Any raw TCP/UDP public port range you offer to end users ([§13.4](#134-raw-tcp-and-udp)) is published there too, and must be small and opened in the core host's cloud firewall.
- The Docker **host kernel** needs WireGuard (Linux 5.6+ has it built in, otherwise install the module). The container only needs `NET_ADMIN`.
- No NAT is involved: the CP process sees the `wg0` interface directly and calls `https://<agent_tunnel_ip>:8443`, using its own tunnel IP as the source address.
- The sidecar generates the core's keypair on first start and writes `public.key`. Publish that key to agents as the core peer (`"api": true`) in the registration response and fleet config.
- Alternatives: `network_mode: host` for the core, or WireGuard configured on the Docker host. Bridge networking plus host-level WireGuard needs forwarding and masquerading and is not recommended.

**Peer files.** The sidecar watches `peers.d/*.conf` (polled every 2 seconds) and applies changes live with `wg syncconf`. One file per agent, `wg-quick` `[Peer]` syntax, for example `peers.d/agt_01HZX.conf`:

```ini
# agent agt_01HZX
[Peer]
PublicKey = 3nGz0fZq0kP1Y0m0bC6gQ0y4e2s0mQ0h0V0m0m0m0m0=
AllowedIPs = 10.77.0.7/32
PersistentKeepalive = 25
```

Guidelines:

- **Write files atomically** (write a temp file in the same directory, `rename`). A half-written file is skipped and the previous state of that peer is kept, but avoid relying on it.
- `AllowedIPs` must be exactly the agent's tunnel `/32`. Two peers claiming the same address are rejected.
- Do **not** set `Endpoint` for agents: they dial the core, and WireGuard learns their endpoint from authenticated packets. An agent's public IP can therefore change or sit behind NAT.
- Remove the file on decommission.
- `pkg/cpkit` implements the writer (`FilePeerWriter`) if you use Go.

**Extra proxy hosts.** If you run additional proxy nodes beyond the core (for regional edges, say), each gets its own tunnel IP and WireGuard key, is added to a proxy group ([§17](#17-fleet-configuration-and-proxy-groups)), and needs peer entries for the agents it must reach (`scactl wg proxy-config` produces them).

**Single point of failure.** One core node is the simple case and is a single point of failure for tenant traffic. To add core/proxy nodes, give each its own tunnel IP and key and add all of them to the proxy group.

---

## 5. Registering an agent

Registration is how a blank VM becomes *your* agent. The agent binary is generic: **your CP's URL is not compiled in**. It arrives at first boot inside a **setup code**.

### 5.1 Setup codes

A setup code is one copy-pasteable string that your CP creates whenever it creates a VM record:

```
sca1.eyJ1IjoiaHR0cHM6Ly9jcC5leGFtcGxlLmNvbSIsInQiOiJhYmMxMjMuLi4iLCJwIjoic2hhMjU2Oi4uLiIsImwiOnsicG9vbCI6ImRlZmF1bHQifX0
```

Format: the literal prefix `sca1.` followed by **base64url (no padding)** of a JSON object:

| Field | Required | Meaning |
|---|---|---|
| `u` | yes | Your CP's base URL (HTTPS), e.g. `https://cp.example.com`. Agents call `{u}/api/agents/register` and `{u}/api/agents/{id}/…`. |
| `t` | yes | One-time bootstrap token: 256 bits of randomness, **single use**, default lifetime 1 hour. |
| `p` | no | SPKI SHA-256 pin of your CP's TLS certificate (`sha256:<hex>`), for CPs not using a public CA. If absent, the agent verifies your certificate against the system trust store. |
| `l` | no | Labels to attach to the agent (`{"pool":"default","region":"nyc3","tier":"standard"}`). |
| `v` | no | Minimum agent version required to register. |

Implementation notes:

- The token is a **secret**. Store only a hash (SHA-256) server-side, bind it to the VM record (and optionally to an expected public IP or cloud instance id), and mark it used atomically on registration.
- Treat the whole code as a secret in transit: deliver it via cloud-init user-data over your provider's API, not email or chat. The agent writes it to `/etc/scagent/setup-code` (mode `0600`) and deletes it after successful registration.
- The agent also accepts the parts separately (`--cp-url`, `--token`, `--cp-pin`) for operators who prefer flags.
- In Go, `apitypes.EncodeSetupCode` builds the string and `pkg/cpkit` adds an issuing store (`SetupCodes.Issue`, default lifetime 1 hour). `docs/spec/testvectors/setup_code.json` is a vector for other languages.

### 5.2 Provisioning a VM

Any provider that supports cloud-init user-data works identically. Minimal user-data (the release location, flags and the full procedure are in the README's *Deploying agents to new VMs*):

```yaml
#cloud-config
package_update: true
packages: [curl, ca-certificates]
runcmd:
  - [ sh, -c, "curl -fsSL https://releases.example.com/scagent/0.1.0/install.sh | SCA_ADMIN_SSH_CIDRS='203.0.113.0/24' sh -s -- --release-base https://releases.example.com/scagent/0.1.0 --yes --setup-code 'sca1.eyJ1…'" ]
```

- `--release-base` points at an HTTPS directory holding a release (`install.sh`, `scagent-installer.tar.gz`, `scagent_linux_<arch>.tar.gz`, `SHA256SUMS`); without it the installer uses GitHub Releases (`--version`, default latest).
- `--yes` lets the installer format the empty data disk it detects (cloud-init has no terminal to confirm on).
- `SCA_ADMIN_SSH_CIDRS` keeps SSH reachable from those CIDRs once the default-deny firewall is applied; empty means SSH is closed.
- `--enable-features allow_setuid,image_builds` (or `SCA_FEATURES=allow_setuid,image_builds`) turns on local features while the installer writes `config.yaml`. Names: `exec`, `allow_setuid`, `nested_containers`, `image_builds`, `host_restarts` (already on); an unknown name stops the installer before it changes anything. An existing `config.yaml` is never changed: the installer says so and you edit `features:` by hand. This opens only the operator's gate. Your fleet config must still set the matching `feature_flags` ([§12.5](#125-confinement-profiles-nested-containers-and-setuid)), and `GET /v1/agent/info` then reports the capability as `true`.

Recommended VM shape: Ubuntu 24.04 LTS or Debian 12 (amd64 or arm64; Podman ≥ 4.9), with an **attached, empty data disk** (the installer formats it XFS with project quotas and mounts it at `/var/lib/scagent`; without one it falls back to a loopback XFS image, and if quotas cannot be provided the agent starts with `disk_quota=false` and *rejects* deployments that request disk limits rather than ignoring them).

The installer installs Podman, nftables, WireGuard tools and the agent, configures the host, registers the agent with your CP, starts it, and runs `scagent doctor`.

### 5.3 The agent → CP endpoints you implement

Your CP exposes three small endpoints (plus optional webhook and metrics receivers). Paths are fixed; they hang off the base URL `u` from the setup code.

| Direction | Method + path | Auth | Purpose |
|---|---|---|---|
| Agent → CP | `POST /api/agents/register` | setup token in body | Exchange the token and the agent's public keys for identity, tunnel address, and initial fleet config. |
| Agent → CP | `POST /api/agents/{agent_id}/heartbeat` | agent signature | Liveness, version, applied generation, capacity. Every 30 s by default. |
| Agent → CP | `GET /api/agents/{agent_id}/config` | agent signature | Pull the current signed fleet config (ETag). |
| Agent → CP | `POST {webhook_url}` | agent signature | Signed event delivery (optional). |
| Agent → CP | `POST {metrics_url}` | agent signature | Metrics push batches (optional). |

**Transport and authentication for these calls.** They are ordinary HTTPS to your public URL. Registration uses TLS verified against system roots (plus the pin `p` if you supplied one). After registration the agent signs every call with its identity key using the **same signing scheme as [§7](#7-authentication-and-request-signing)**, except that `X-SCA-Key-Id` carries the `agent_id` and you verify against the `sign` public key the agent registered. Apply the same ±60 s timestamp window and nonce replay cache on your side.

#### `POST /api/agents/register`

Request:

<!-- fixture: register_request type=RegisterRequest -->
```json
{
  "token": "iZfsmj2h5EeSuTb5uv_WdCYpANWvi_3qsjUS0Rdm3gk",
  "agent": {
    "version": "0.1.0",
    "api_versions": ["v1"],
    "machine_id": "bc020a35b7f9cb1382e7b534c68e3c53",
    "cloud_instance_id": "i-0abc123def456"
  },
  "public_keys": {
    "sign":     "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=",
    "enc":      "AclmB//JPxf0x0FMvs9WKouxgBwKYIBn+6qEmfh3bS0=",
    "wg":       "3nGz0fZq0kP1Y0m0bC6gQ0y4e2s0mQ0h0V0m0m0m0m0=",
    "tls_spki": "sha256:01ce8340469c784d6b3aa0a2e59647f213805173b4c31a2f7757655435b66320"
  },
  "labels": { "pool": "default", "region": "nyc3" },
  "facts": {
    "hostname": "agent-nyc3-01",
    "public_ips": ["203.0.113.20"],
    "private_ips": ["10.132.0.4"],
    "cpu_count": 4,
    "memory_bytes": 8589934592,
    "disk_bytes": 107374182400,
    "os": "ubuntu 24.04", "kernel": "6.8.0-45-generic", "arch": "amd64",
    "podman_version": "5.0.3",
    "provider": "digitalocean",
    "capabilities": { "disk_quota": true, "wireguard": true, "cgroup_v2": true, "backup": true }
  }
}
```

| Field | Notes |
|---|---|
| `public_keys.sign` | Ed25519 identity key. You verify all later agent→CP signatures with it, and the CP pins it. |
| `public_keys.enc` | X25519 public key you **seal secrets to** ([§8](#8-sealed-secrets)). Long-lived. |
| `public_keys.wg` | WireGuard public key (Curve25519, 32 bytes, base64). Goes into the core's `peers.d` file. |
| `public_keys.tls_spki` | SHA-256 of the agent's TLS certificate `SubjectPublicKeyInfo`. You pin it on every connection to the API. |
| `facts.*` | Informational. Use for placement and dashboards; do not authenticate on it. |

Success response `200`:

<!-- fixture: register_response type=RegisterResponse -->
```json
{
  "agent_id": "agt_01HZXK3M9P",
  "cp": {
    "keys": [
      { "id": "k2", "ed25519": "096kPOINxudttfXjzmEe1LDH1QRtF3bx8iI31QPBU68=", "role": "admin" },
      { "id": "k1", "ed25519": "4wcYsZ3lG0v+kLpySep5/9tVCt2J//MOVcOG6Csv9y8=", "role": "admin" },
      { "id": "mon", "ed25519": "kCKXe7XhvzYUFc0QjBfufvgipp/efTVBxnerghAl+FQ=", "role": "read-only" }
    ],
    "tls_client_spki": ["sha256:37b490bdfad4e92b9db69cfb84aca2bfb1926073feb8775e27990cb07fea07c3", "sha256:7a091ac4f56edeb631f2082cdbf91a65e4ec5a8bc3689442053c88a76530ddf3"]
  },
  "tunnel": {
    "ip": "10.77.0.7",
    "overlay_cidr": "10.77.0.0/16",
    "mode": "wireguard"
  },
  "fleet_config": {
    "generation": 42,
    "issued_at": "2026-09-20T15:00:00Z",
    "cp_keys": [
      {
        "id": "k2",
        "ed25519": "096kPOINxudttfXjzmEe1LDH1QRtF3bx8iI31QPBU68=",
        "role": "admin"
      },
      {
        "id": "k1",
        "ed25519": "4wcYsZ3lG0v+kLpySep5/9tVCt2J//MOVcOG6Csv9y8=",
        "role": "admin"
      },
      {
        "id": "mon",
        "ed25519": "kCKXe7XhvzYUFc0QjBfufvgipp/efTVBxnerghAl+FQ=",
        "role": "read-only"
      }
    ],
    "cp_tls_client_spki": [
      "sha256:37b490bdfad4e92b9db69cfb84aca2bfb1926073feb8775e27990cb07fea07c3",
      "sha256:7a091ac4f56edeb631f2082cdbf91a65e4ec5a8bc3689442053c88a76530ddf3"
    ],
    "data_path": "wireguard",
    "overlay": {
      "cidr": "10.77.0.0/16",
      "listen_port": 51820
    },
    "core_endpoint": "core.example.com:51820",
    "proxy_groups": {
      "default": [
        {
          "name": "core-1",
          "wg_public_key": "R7/pFlvCySvXujLmjjEa7PweHX61GjSclij11C8eyHI=",
          "tunnel_ip": "10.77.1.5",
          "api": true
        }
      ],
      "eu-edge": [
        {
          "name": "edge-eu-1",
          "wg_public_key": "tJrNgm49zCa/atlY/G+M7f755I/ZbocYsVBbej7SwOE=",
          "tunnel_ip": "10.77.2.5"
        }
      ]
    },
    "api_sources": [
      {
        "cidr": "198.51.100.0/24"
      }
    ],
    "heartbeat_interval_s": 30,
    "min_agent_version": "0.1.0",
    "webhook_url": "https://cp.example.com/api/agents/events",
    "metrics_url": null,
    "backup_targets": {
      "b2-main": {
        "endpoint": "https://s3.us-west-004.backblazeb2.com",
        "bucket": "acme-scagent-backups",
        "sealed_credentials": {
          "v": 1,
          "enc": "4PLnwwGv3ty2J0Mm4N0jow5thH9LzDvfA0nM5ucekB4",
          "ct": "VSf3NWqHzsXQYXZzMrr23VKo2YrUaXBL4n5utAOrkudVJ_c1aofOxdBhdnMyuvbdUqjZitRpcEvifm60A6uS5w"
        },
        "recipients": []
      }
    },
    "feature_flags": {
      "exec": false
    },
    "signed_by": "k1",
    "signature": "rW7_x04-zXfMa7PqhSnqtgDWqUsbNtN8Asv11HHqF5mtbv_HTj7Nd8xrs-qFKeq2ANapSxs203wCy_XUceoXmQ"
  },
  "heartbeat_interval_s": 30,
  "webhook_url": "https://cp.example.com/api/agents/events"
}
```

| Field | Meaning |
|---|---|
| `agent_id` | Your identifier for this agent. Opaque string, `[A-Za-z0-9_-]{1,64}`. |
| `cp.keys` | The **set** of CP signing keys the agent will trust, each with an id and role. |
| `cp.tls_client_spki` | SPKI pins of the client certificates you will present. |
| `tunnel.ip` / `overlay_cidr` | The agent's tunnel address and the overlay it lies in. The agent validates that `ip` is inside `overlay_cidr`, and that the overlay does not overlap any local route. |
| `tunnel.mode` | `wireguard` (default) or `direct` ([§6.5](#65-direct-mode-private-networks-and-local-development)). |
| `fleet_config` | The initial signed bundle: core peer(s), proxy groups, core endpoint, feature flags, backup targets. See [§17.1](#171-the-fleet-config-bundle). The agent must have this **before it opens any published ports** (default deny until applied). |

Failure responses: `400` malformed request; `401` unknown, expired, or reused token (respond identically for all three; do not leak which); `409` the VM record is already registered; `422` unacceptable facts (for example `overlay_conflict` reported earlier, or below `v`).

Registration is **not retried blindly**: on network errors the agent retries with backoff, but the token is single use, so if your side consumed the token and the response was lost, the agent's retry gets `401` and the operator needs a new setup code. Make the consume-and-respond step atomic and idempotent per `machine_id` where you can (for instance, return the same registration to a second identical request for a few minutes).

#### `POST /api/agents/{agent_id}/heartbeat`

Sent every `heartbeat_interval_s` (default 30). Signed by the agent.

<!-- fixture: heartbeat type=Heartbeat -->
```json
{
  "agent_id": "agt_01HZXK3M9P",
  "time": "2026-09-20T15:04:05Z",
  "version": "0.1.0",
  "uptime_s": 86400,
  "applied_generation": 42,
  "clock_skew_ms": -12,
  "deployments": { "total": 12, "running": 9, "degraded": 1 },
  "capacity": { "memory_free_bytes": 3221225472, "cpu_free_millicores": 1500, "disk_free_bytes": 53687091200, "ports_free": 19800 },
  "tunnel": { "last_handshake": "2026-09-20T15:03:58Z" },
  "health": "ok",
  "degraded_reasons": []
}
```

`clock_skew_ms` is the agent's clock minus yours, measured from the `Date` header of your previous heartbeat response (so it is `0` until the first reply, and accurate to about ±0.5 s plus half the round trip); keep your HTTP server's `Date` header on. Respond `200` with any small JSON body (or `204`). Your reply may include `"latest_generation": 43`; if it exceeds the agent's applied generation the agent pulls config immediately instead of waiting for its next interval. **Use `applied_generation` to show per-agent lag and alert on stragglers.**

`deployments.running` counts deployments in state `running`; `degraded` (omitted when 0) counts those of them with a service in `services_down`.

`host_restart` is present while the host needs a restart, for example after a kernel update: the state, the reasons and the planned time, in the shape shown in [§18.6](#186-planned-host-restarts).

Missing heartbeats mean the agent, its tunnel, or its network is down, **not** that its containers stopped: running containers are owned by Podman and keep running through any CP outage.

#### `GET /api/agents/{agent_id}/config`

Returns the current signed fleet config for this agent. Support `ETag`/`If-None-Match`: reply `304` when the agent already has the current version. Details of the bundle are in [§17](#17-fleet-configuration-and-proxy-groups).

### 5.4 What registration does, step by step

1. **You** create a VM record and a setup code bound to it; provision the VM with the code in user-data.
2. On first start the **agent** decodes the code and generates its keys: Ed25519 identity, X25519 encryption, WireGuard, and a self-signed API TLS certificate. Private keys never leave the VM. It gathers facts and calls `register` with the token, public keys, labels and facts.
3. **You** validate the token (unused, unexpired, IP/instance constraints), allocate a tunnel IP from the overlay, write the agent's peer file into the core's `peers.d`, and return identity, CP keys, tunnel address and initial fleet config.
4. The **agent** deletes the setup code, persists its identity, applies the firewall (default-deny), brings up `wg-sca` and dials the core endpoint with keepalive, starts the mTLS API listener on its tunnel IP, and becomes `ready`.
5. **You** verify reachability with `GET https://<tunnel_ip>:8443/v1/agent/info` over the tunnel ([§6.3](#63-verifying-connectivity)), check that the returned certificate pin and public keys match what the agent registered, then mark the agent `active` in your system.

The only traffic that leaves the tunnel is registration, heartbeat and config pull, and they are always outbound from the agent.

### 5.5 Identity, cloning and re-registration

- **Clone safety.** The agent records its cloud instance id and machine id at registration and refuses to start if they change (as happens when a disk image of a registered VM is cloned). Identity keys are generated at first start, never at image build time. Bake the agent into images if you like, but never a registered identity.
- **Lost identity or a wiped VM** needs a new setup code and a fresh registration; treat it as a new agent.
- **Moving a VM to a different CP:** call `POST /v1/agent/decommission`, then start over with a new setup code. The agent is generic; no rebuild is needed.

---

## 6. Reaching the agent over WireGuard

### 6.1 How the tunnel works

Hub and spoke: the **core deployment is the hub** with a stable public UDP endpoint (default `51820`), and **every agent is a peer of the core**. The agent runs a kernel WireGuard interface named `wg-sca` (managed through netlink; no `wg-quick`).

- On the agent: `wg-sca` has address `<tunnel_ip>/32` (inside the overlay), one peer (the core; more if you publish several `api`/proxy peers) with `AllowedIPs` exactly the core's tunnel `/32`, and `PersistentKeepalive = 25`.
- On the core: one peer per agent with `AllowedIPs = <agent_tunnel_ip>/32` ([§4.3](#43-the-core-deployment-and-the-wireguard-sidecar)).
- **Either side can initiate**, but in practice the agent dials out (from its own configuration), so agent VMs need **no inbound ports**. WireGuard learns an agent's endpoint from authenticated packets, so an agent that changes public IP or sits behind NAT heals itself as long as the core endpoint is stable.
- If `core_endpoint` is a DNS name, the agent re-resolves it every 60 seconds and updates the peer.

### 6.2 What travels through the tunnel

| Traffic | From → to | Notes |
|---|---|---|
| Agent API calls | CP → `https://<agent_tunnel_ip>:8443/v1/...` | mTLS + signed requests still apply inside the tunnel. |
| Tenant traffic (HTTP, TCP, UDP) | proxy → `<agent_tunnel_ip>:<host_port>` | Only peers marked as proxies in the group can connect; cryptokey routing makes the source address unforgeable. |
| Registration, heartbeat, config pull | agent → `https://<cp-public-url>/...` | **Outside** the tunnel: ordinary outbound HTTPS. |

Security properties you get from the tunnel: confidentiality and integrity for all of the above; **source authentication** (a packet is accepted only if it decrypts under the peer's key and its inner source is that peer's tunnel IP, so spoofing a proxy is not possible, even for UDP); and no reply to unauthenticated packets on the WireGuard port, so it does not answer scans. In the default mode the API is unreachable from any other interface.

### 6.3 Verifying connectivity

From the CP side of the tunnel, after registration:

```bash
# reachability at the network layer
ping -c1 10.77.0.7

# authenticated API check (see §7 for how to sign; scactl does it for you)
scactl info --agent https://10.77.0.7:8443 --key-dir ~/.config/scactl/prod --agent-pin sha256:<tls_spki>
scactl wireguard --agent https://10.77.0.7:8443 --key-dir ~/.config/scactl/prod --agent-pin sha256:<tls_spki>
# key dir: client.crt, client.key, sign.key (from `scactl keygen`) and an optional
# key-id file holding the id the agent pinned the key under (default: base64url public key)
```

Programmatically: `GET /v1/agent/wireguard` returns the interface state:

<!-- fixture-skip: abbreviated values (...) -->
```json
{
  "interface": "wg-sca",
  "tunnel_ip": "10.77.0.7",
  "mtu": 1380,
  "listen_port": 51820,
  "peers": [
    { "name": "core-1", "public_key": "Zm9v…=", "tunnel_ip": "10.77.1.5", "api": true,
      "endpoint": "198.51.100.10:51820", "last_handshake": "2026-09-20T15:03:58Z",
      "rx_bytes": 1048576, "tx_bytes": 2097152 }
  ]
}
```

A tunnel is healthy when `last_handshake` is within roughly the last 3 minutes (handshakes happen when traffic flows and on the 25-second keepalive; they refresh about every 2 minutes under traffic). An old or empty `last_handshake` means the agent cannot reach the core endpoint, the keys do not match the peer file, or UDP `51820` is blocked in between.

### 6.4 MTU, overhead and UDP

- Per-packet overhead is **60 bytes over IPv4** (80 over IPv6): WireGuard header and auth tag plus the outer UDP/IP headers.
- The agent derives the tunnel MTU from the NIC MTU minus 80 (default 1420; for example **1380 on clouds with a 1460-byte NIC such as GCP**) and clamps TCP MSS on `wg-sca`. TCP needs no action from you.
- **UDP applications** sending datagrams near the path MTU may fragment or be dropped. Tell tenants to keep datagrams under about 1300 bytes, or size for the MTU reported in `GET /v1/agent/wireguard`.
- CPU and latency cost is small (kernel ChaCha20-Poly1305, well under a millisecond added); throughput is normally limited by the VM NIC or internet path first.

### 6.5 Direct mode (private networks and local development)

`data_path: direct` skips WireGuard. The API listens on all addresses and the firewall admits only `api_sources`; published ports are reachable from the CIDRs or hostnames in the proxy groups; `host_ip` in port reports is the VM's own address. **Use it only inside a trusted private network or for local development**: source addresses can be forged (trivially for UDP) and tenant traffic is unencrypted unless the application uses TLS. mTLS and request signing on the API still apply.

Safety rails (local agent configuration, not changeable by your CP):

- An agent in `wireguard` mode cannot be switched to `direct` unless the operator set `wireguard.allow_direct: true` on that VM.
- In direct mode, `0.0.0.0/0`, `::/0`, and any prefix broader than `/16` (IPv4) or `/48` (IPv6) are rejected in proxy groups unless `firewall.allow_broad_cidrs: true` is set locally.

### 6.6 Troubleshooting checklist

| Symptom | Likely cause |
|---|---|
| Registration succeeds, but you cannot reach `https://<tunnel_ip>:8443` | Peer file not written or has the wrong `PublicKey`/`AllowedIPs`; core not published on UDP `51820`; core kernel lacks WireGuard; your CP process is not in the sidecar's network namespace. |
| Handshake OK, TLS handshake fails | You presented a client certificate whose key is not in `cp.tls_client_spki`, or your pin of the agent certificate does not match `tls_spki` (the certificate has changed: see key rotation). |
| TLS OK, every request `401` | Signature or clock problem ([§7.4](#74-clock-nonces-and-replay-protection)); wrong `X-SCA-Key-Id`. |
| Small requests work, large downloads hang | MTU/MSS problem on a path in front of the core (rare); check the MTU reported by the agent against the path. |
| Registration fails with `overlay_conflict` | Your overlay CIDR overlaps a route or network on the VM. Choose a different overlay. |
| Agent reports `tunnel_stale` in heartbeats | No handshake for over 180 s: check that the core endpoint resolves and UDP is open outbound from the agent. |

---

## 7. Authentication and request signing

Every request to the agent API needs **all** of the following. Requests missing any of them are rejected, and there are **no unauthenticated endpoints**.

1. A **TLS 1.3 mutual-TLS connection** whose client certificate key is in the agent's pinned CP set.
2. Correct **pinning of the agent's own certificate** by you (the client).
3. An **Ed25519 request signature** by a pinned CP key, with a fresh timestamp and a unique nonce.
4. A key **role** that permits the HTTP method.

### 7.1 Mutual TLS with pinned keys (no PKI)

There is no certificate authority in this system, and no DNS name is required.

- **Agent identity:** at first start the agent generates an Ed25519 key and a self-signed certificate (with IP SANs for its addresses). You learn the certificate's **SPKI SHA-256** at registration (`public_keys.tls_spki`) and must verify it on **every** connection. Do not disable verification; replace it with pin checking.
- **CP identity:** you present a client certificate (self-signed is fine). The agent's TLS stack checks its public key against the pinned set from registration and fleet config, **before any HTTP is parsed**; anyone else fails the handshake.
- TLS 1.3 only. HTTP/1.1 and HTTP/2 both work; TLS session tickets are disabled.

Go example: pin the agent by SPKI while skipping normal chain validation.

```go
func pinnedTLS(clientCert tls.Certificate, wantSPKISHA256 [32]byte) *tls.Config {
    return &tls.Config{
        MinVersion:   tls.VersionTLS13,
        Certificates: []tls.Certificate{clientCert},
        // Normal verification is replaced by the pin check below, because there is no CA.
        InsecureSkipVerify: true,
        VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
            if len(raw) == 0 { return errors.New("no server certificate") }
            cert, err := x509.ParseCertificate(raw[0])
            if err != nil { return err }
            if sha256.Sum256(cert.RawSubjectPublicKeyInfo) != wantSPKISHA256 {
                return errors.New("agent certificate pin mismatch")
            }
            return nil
        },
    }
}
```

In other languages, do the equivalent: compute SHA-256 over the DER `SubjectPublicKeyInfo` of the server certificate and compare in constant time.

Note for TLS 1.3 clients: the server validates the client certificate **after** the client finishes its handshake, so a rejected client certificate can surface as an error on the first read or write rather than during connect. Treat any early failure as an authentication failure.

### 7.2 Request signing

Every request carries four headers:

| Header | Value |
|---|---|
| `X-SCA-Key-Id` | The id of your pinned signing key (e.g. `k1`). |
| `X-SCA-Timestamp` | Current Unix time in **seconds**, decimal (e.g. `1789946012`). |
| `X-SCA-Nonce` | 16–64 characters of `[A-Za-z0-9_-]`, unique per request. 16 random bytes base64url-encoded (22 chars) is recommended. |
| `X-SCA-Signature` | `base64url` (**no padding**) of the 64-byte Ed25519 signature of the canonical string below. |

**Canonical string.** Seven lines joined with a single `\n`, **no trailing newline**:

```
SCA-ED25519-V1
<METHOD>                     upper-case HTTP method
<path>                       the request path exactly as sent (still percent-encoded), starting with "/"
<query>                      the query string re-encoded with parameters sorted by key then value; empty line if none
<timestamp>                  same decimal seconds as the header
<nonce>                      same as the header
<hex(sha256(body))>          lower-case hex; the hash of the empty string when there is no body
```

Rules that matter:

- **Hash the exact bytes you send.** Serialize your JSON once, hash and send that same byte slice. Never re-serialize before hashing, and do not let an HTTP library re-encode the body.
- **The path is not decoded.** `/v1/hostnames/a%2Fb` is signed with `%2F` intact.
- **Query canonicalization:** parse into key/value pairs, sort by key then value, and encode with standard form encoding (`application/x-www-form-urlencoded` rules: space as `+`, reserved characters percent-encoded with upper-case hex). Go's `url.Values.Encode()` is the reference. If you have no query, the query line is empty (the string still contains the empty line).
- `Content-Type` and other headers are **not** signed.
- `HEAD`/`GET` requests without a body hash the empty string, `e3b0c442…b855`.

**Worked example (verifiable test vector).** Ed25519 private key seed = the 32 bytes `00 01 02 … 1f`; public key (base64) `A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=`. Request: `POST /v1/deployments/app-7f3a9c/redeploy?service=web` with body `{"pull":true}` (13 bytes), timestamp `1789946012`, nonce `Zx3yQp0mF7aBn2cD9eG5hA`.

Canonical string:

```
SCA-ED25519-V1
POST
/v1/deployments/app-7f3a9c/redeploy
service=web
1789946012
Zx3yQp0mF7aBn2cD9eG5hA
8081cbce3f652737d5e9f39909f08a109cb4d6f80e954d3538c608d58811952f
```

Expected `X-SCA-Signature`:

```
JpNB-aqKlYn_Ws_8Uo8Mfz8j2LS-siKCTk_5ZxDQ8AUFfUVkpGfC6lcV_cghM56B0LwQ1-DOQUnAc35Sl6j-AA
```

(Ed25519 signatures are deterministic, so your implementation must reproduce this exactly. The full vector set, including multi-parameter queries and escaped paths, is in `docs/spec/testvectors/`.)

**Python reference signer** (`pip install cryptography requests`):

```python
import base64, hashlib, os, time, json
from urllib.parse import urlsplit, parse_qsl, urlencode
from cryptography.hazmat.primitives.asymmetric import ed25519

def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def sign_headers(priv: ed25519.Ed25519PrivateKey, key_id: str, method: str, url: str,
                 body: bytes = b"", ts: int | None = None, nonce: str | None = None) -> dict:
    parts = urlsplit(url)
    query = urlencode(sorted(parse_qsl(parts.query, keep_blank_values=True)))
    ts = ts if ts is not None else int(time.time())
    nonce = nonce or b64u(os.urandom(16))
    canonical = "\n".join([
        "SCA-ED25519-V1", method.upper(), parts.path, query,
        str(ts), nonce, hashlib.sha256(body).hexdigest(),
    ])
    sig = priv.sign(canonical.encode())
    return {"X-SCA-Key-Id": key_id, "X-SCA-Timestamp": str(ts),
            "X-SCA-Nonce": nonce, "X-SCA-Signature": b64u(sig),
            "Content-Type": "application/json"}
```

> Python's `urlencode` uses `quote_plus`, which matches Go's `Values.Encode()` for ordinary keys and values. If you use unusual characters in query values, check them against the test vectors.

**Go:** `pkg/client` signs every request it sends (and pins the agent certificate); you only supply `SignKey` and `KeyID` in `client.Options`. `docs/spec/testvectors/signing.json` holds this example plus vectors for empty bodies, multi-parameter queries and escaped paths.

### 7.3 Roles and what a `401`/`403` means

| Role | Allowed |
|---|---|
| `admin` | Every method on every endpoint. |
| `read-only` | `GET` and `HEAD` only. Suitable for monitoring; note that `POST /deployments/{id}/exec` and sensitive reads that are marked *admin* in the endpoint tables refuse it even for `GET`. |

- **`401 unauthorized`** — signature, key id, timestamp or nonce problem. The body carries only a coarse `details.reason` (`signature`, `stale`, `replayed`), deliberately not distinguishing "unknown key id" from "bad signature".
- **`403 forbidden`** — signature valid, but the key's role does not allow this method or endpoint.

### 7.4 Clock, nonces and replay protection

- The agent rejects a timestamp **more than 60 seconds** from its own clock (past or future) as `stale`. Run NTP (`chrony`) on your CP hosts. The agent reports its own `clock_skew_ms` in heartbeats.
- The agent remembers each `(key id, nonce)` for about 150 seconds and rejects repeats as `replayed`. **Never reuse a nonce, and generate a fresh nonce and timestamp on each retry** (a retry is a new signed request; use `Idempotency-Key` for safety, [§9.2](#92-idempotency)).
- A nonce is recorded only after the signature verifies, so an attacker cannot burn your nonces by sending garbage.
- Streaming endpoints (logs, events) are signed once, on the initial request; the timestamp window applies to the start of the stream only.

### 7.5 Limits

- Request bodies are limited to **1 MiB** (`413 payload_too_large`). Compose documents (≤ 256 KiB) travel inside the JSON body.
- Per-source rate limiting applies (default 100 requests/second with a burst of 200); excess requests get `429` with `Retry-After`. Behind the tunnel all your traffic arrives from your core's tunnel IP, so the limit is a coarse safety net, not a throttle you should normally meet.

---

## 8. Sealed secrets

Any field that carries a secret is encrypted **by your CP, to the agent's long-term encryption public key**, before it is put in a request. The agent alone can open it. Intermediaries, request logs and API logs never see plaintext.

Sealed fields: registry credentials, secret environment variables (`env_secret`), secret compose `secrets`, backup-target credentials, and backup data keys for restore.

### 8.1 The envelope

Sealed values are objects with three fields:

<!-- fixture-skip: illustrative envelope with abbreviated values -->
```json
{ "v": 1, "enc": "base64url…", "ct": "base64url…" }
```

- `v` — format version, `1`.
- `enc` — the HPKE encapsulated key (32 bytes for X25519), base64url, no padding.
- `ct` — the ciphertext including its authentication tag, base64url, no padding.

Everywhere the API says `"sealed": "<...>"` in a field, it is this envelope (as a JSON object, or its compact JSON form encoded as a string; the reference schemas in `docs/api/openapi.yaml` show the exact typing per field).

### 8.2 Algorithm (HPKE, RFC 9180, base mode)

| Parameter | Value |
|---|---|
| KEM | DHKEM(X25519, HKDF-SHA256), id `0x0020` |
| KDF | HKDF-SHA256, id `0x0001` |
| AEAD | ChaCha20-Poly1305, id `0x0003` |
| Mode | Base (no PSK, no sender authentication) |
| Recipient key | The agent's `enc` public key: from `GET /v1/agent/info` (`public_keys.enc`) or registration |
| `info` | The constant ASCII string `scagent-sealed-v1` |
| `aad` | A context string (below), binding the ciphertext to its purpose |
| Plaintext | UTF-8 JSON (below) |

**AAD prevents cut-and-paste attacks** (moving a ciphertext meant for one field or one deployment into another). Use exactly:

| Field | AAD (ASCII) | Plaintext |
|---|---|---|
| `env_secret.sealed` | `<deployment_id>\|env_secret` | JSON object `{"NAME":"value", …}` |
| `registry_auth[].sealed` | `<deployment_id>\|registry_auth\|<server>` | `{"username":"…","password":"…"}` |
| Backup target `sealed_credentials` | `agent\|backup_target\|<target_name>` | `{"access_key_id":"…","secret_access_key":"…"}` |
| `restore_from.sealed_key` | `<new_deployment_id>\|restore_key` | `{"kid":"<recipient id>","data_key":"<base64 of 32 bytes>"}` |

Any decryption failure yields the same opaque error (`invalid_sealed_value`); the agent gives no oracle about why.

### 8.3 Libraries

Use a maintained RFC 9180 implementation: Go — `pkg/client/helpers` (`SealValue`, `SealForAgent`), or `github.com/cloudflare/circl/hpke`; Rust — `hpke`; Python — `pyhpke`; JavaScript — `hpke-js`; Java/Kotlin — Bouncy Castle. Validate against the **RFC 9180 Appendix A.2** vectors (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305), and against `docs/spec/testvectors/sealed.json` (a recipient key pair plus sealed values for every AAD form; your implementation must open them).

### 8.4 Handling rules

- Fetch and cache the agent's `enc` key at registration; verify it again in `GET /v1/agent/info` if in doubt (it must match).
- Secrets are **never** returned by the API. Responses redact env values and omit registry credentials.
- The agent stores secrets encrypted at rest (XChaCha20-Poly1305 under a local data key), so `redeploy`, `recreate`, restores and scheduled backups work after a reboot without you re-sending them. With `features.persist_secrets: false` in the agent's local `config.yaml` (the CP cannot change it) the data key lives only in `/run/scagent` (tmpfs): secrets survive agent restarts and upgrades but not a reboot. After a reboot, operations that need a deployment's stored secrets (`redeploy`, `patch`, `recreate`, scheduled backups) fail with `409 conflict` and `details.reason: "secrets_not_held"`; re-send the full spec with its `env_secret`/`registry_auth` via `PUT /v1/deployments/{id}` to recover. Running containers keep the secrets Podman already holds for them.
- Do not log request bodies on your side; the sealed values are safe, but `env` (non-secret) may still be sensitive.

---

## 9. API conventions

**Base URL:** `https://<agent_tunnel_ip>:8443/v1` (the agent's own address in `direct` mode). All bodies are JSON (`Content-Type: application/json; charset=utf-8`) except log/event streams (NDJSON or SSE) and the Prometheus endpoint (text).

### 9.1 General rules

- **Versioning:** the major version is in the path (`/v1`). Supported versions are listed in `GET /v1/agent/info` (`api_versions`). Within `v1` the agent may add fields to responses and new optional request fields; **ignore unknown response fields** and never depend on field order.
- **Strict requests:** unknown fields in request bodies are rejected with `400 invalid_body` naming the field, and so is trailing data after the JSON value. This catches typos instead of silently ignoring them.
- **Identifiers:** `deployment_id` matches `^[a-z0-9][a-z0-9-]{0,62}$`. Service, volume and network names must match `^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`. Choose deployment ids you can derive from your own records (for example `app-<your-primary-key>`); they are permanent and appear in labels and audit logs.
- **Formats:** RFC 3339 UTC timestamps; sizes in bytes; CPU in millicores; durations in seconds with an `_s` suffix in field names.
- **Media types:** send `Content-Type: application/json` on requests with a body. `PATCH` accepts `application/merge-patch+json` or `application/json` (JSON Merge Patch semantics, [§11.5](#115-update-patch-and-redeploy)).
- **Redaction:** secret values are never returned. Environment variable *values* in deployment responses are shown as `"***"`; sealed inputs are omitted.
- **Trailing slashes and path cleaning:** use canonical paths without trailing slashes. Paths are signed as sent, and non-canonical paths fail closed.

### 9.2 Idempotency

Every mutating request (`POST`, `PUT`, `PATCH`, `DELETE`) may carry an `Idempotency-Key` header (1–128 characters of `[A-Za-z0-9_.:-]`). Retrying the same request with the same key within **24 hours** returns the **stored response** (status, body, `Location`) with an extra header `Idempotent-Replayed: true`, and does not execute again.

| Situation | Result |
|---|---|
| First request with a key | Executes; response stored. |
| Retry with the same key, same method/path/query/body | Stored response returned. |
| Same key, **different** request | `409 idempotency_key_reused`. |
| Same key while the first request is still in flight | `409 conflict` with `Retry-After: 1`. Retry shortly. |
| First response was `5xx` or `429` | Not stored; a retry executes again. |
| First response was `4xx` | Stored (retrying will not change the outcome). |
| Response larger than 1 MiB | Executed, but not cached. |

Keys are scoped to the calling CP key, so two CP keys can use the same string. **Always send an `Idempotency-Key` on creates, deletes and backups**, and choose it from your own record (for example `create-<order id>`), so a crashed and restarted CP retries the same key. Signing is per attempt: each retry has a new timestamp and nonce but the same `Idempotency-Key`.

Independently of the header, creating a deployment whose id already exists with an **identical** spec returns the existing deployment/operation, so a lost response is harmless. A different spec under an existing id is `409 deployment_exists`.

### 9.3 Long-running operations

Pulls, deploys, updates, backups, restores and deletes can take a long time. They return **`202 Accepted`** with an operation and a `Location: /v1/operations/{id}` header:

<!-- fixture-skip: abbreviated timestamps in steps -->
```json
{
  "id": "op_9f2c41d07a3b5e8c1d2f3a4b",
  "kind": "deployment.create",
  "deployment_id": "app-7f3a9c",
  "state": "running",
  "created_at": "2026-09-20T15:04:05Z",
  "updated_at": "2026-09-20T15:04:12Z",
  "steps": [
    { "name": "validate",       "state": "succeeded", "started_at": "…", "finished_at": "…" },
    { "name": "admit",          "state": "succeeded" },
    { "name": "resolve_images", "state": "running", "detail": "pulling ghcr.io/acme/web:1.4" },
    { "name": "containers",     "state": "pending" }
  ],
  "result": null,
  "error": null
}
```

| Field | Meaning |
|---|---|
| `kind` | One of `deployment.create`, `deployment.update`, `deployment.patch`, `deployment.start`, `deployment.stop`, `deployment.restart`, `deployment.redeploy`, `deployment.delete`, `deployment.restore`, `deployment.exec`, `backup.create`, `backup.verify`, `backup.delete`, `agent.upgrade`, `agent.decommission`. |
| `state` | `pending`, `running`, `succeeded`, `failed`. |
| `steps[]` | Named steps with their own states and optional `detail`; useful for progress UIs. Step names are informative and may grow over time. |
| `result` | On success, the kind-specific result: for a create, update or restore, the deployment object (plus `post_deploy_output` when scripts ran, capped at 64 KiB per stream); for a delete, `freed_bytes`, `removed` (and `kept`); for `backup.create`, `backup_id`, `target`, `bytes`, `volumes`, `duration_s`, `restarted`; for `backup.verify`, `ok`, `parts`, `bytes`; for `backup.delete`, `backup_id`, `deployment_id`, `target`, `objects`, `bytes`; for exec, `exit_code`, `stdout`, `stderr`, `truncated`, `timed_out`. |
| `error` | On failure, an error object `{code, message, details}` (same shape as HTTP errors). Only stable codes and messages are stored; never raw internal errors. |

- **Poll:** `GET /v1/operations/{id}` returns the operation (`404` if unknown; operations are kept for at least 24 hours).
- **Wait:** add **`?wait=true`** to the original request to make it synchronous, up to **120 seconds**. If the operation succeeds in time you get the final result (`201`/`200` with the deployment; for `DELETE`, `200` with the finished operation); if it fails in time you get its error as the HTTP error response (same `code` and status as the operation's `error`); otherwise `202` with the operation, and you continue polling. `?wait=true` is supported on the deployment endpoints (create, update, patch, hostnames, start, stop, restart, redeploy, delete, exec), not on backup endpoints. Disconnecting never cancels the operation, which runs in the agent independently of your request.
- **Mutual exclusion:** the agent serializes work on one deployment. A second *mutating* request for a deployment that has an operation in flight returns `409 operation_in_progress` with the running operation id in `details.operation_id`; retry after it finishes.
- **Crash safety:** operations are journaled. If the agent restarts mid-operation, the reconciler rolls it forward or cleans up, and the operation ends `succeeded` or `failed`; a deployment never stays half-created.

### 9.4 Errors

Every non-2xx response has this body:

<!-- fixture: error_insufficient_capacity type=ErrorBody -->
```json
{ "error": { "code": "insufficient_capacity", "message": "Not enough memory to start this deployment", "details": { "resource": "memory", "required": 2147483648, "available": 1073741824 } } }
```

`code` is a stable machine-readable string; `message` is for humans and may change; `details` is code-specific. Handle errors by `code`. The complete catalog is in [§20](#20-error-reference). Status codes:

| Status | Meaning |
|---|---|
| `200` `201` `202` `204` | Success (`202`: operation started). |
| `400` | Validation error in the request. |
| `401` | Authentication failed (signature, timestamp, nonce). |
| `403` | Key role does not permit this. |
| `404` | Unknown deployment, service, operation or backup. |
| `409` | Conflict: capacity, state, id exists, operation in progress, idempotency key reuse, stale generation. |
| `413` | Body larger than 1 MiB. |
| `422` | Semantically invalid: policy violation (unsupported compose key, unpullable image, bad post-deploy). |
| `429` | Rate limited. Honor `Retry-After`. |
| `503` | Agent not ready (starting up, Podman unavailable, firewall not applied). Retry with backoff. |

### 9.5 Pagination and filtering

List responses are `{ "items": [...], "next": "<cursor or null>" }`. `GET /deployments` is paginated: `limit` (default 50, max 200) and an opaque `cursor` (pass `next` back). The other lists (`/hostnames`, backups, discovery) return everything with `next: null`. Metric history endpoints take their own `cursor` ([§15.2](#152-metrics)); events use `since=<seq>` ([§15.3](#153-events)). Filters are given per endpoint (`state`, `label=key=value` repeatable, `hostname`).

### 9.6 Health and readiness of the API itself

`503 not_ready` is returned by all endpoints except `GET /v1/agent/health` and `GET /v1/agent/info` while the agent is starting or degraded (for example the firewall could not be applied: the agent **fails closed** and will not serve deployments until it is). Back off and retry.

---

## 10. Endpoint reference: agent

All paths are relative to `/v1`. **Role** shows the minimum role: `read` (either role) or `admin`.

| Method | Path | Role | Description |
|---|---|---|---|
| GET | `/agent/info` | read | Identity, version, capabilities, public keys, labels, host facts, applied generation. |
| GET | `/agent/health` | read | Liveness and readiness detail. |
| GET | `/agent/capacity` | read | Totals, reserved, committed, free. See [§14](#14-capacity-and-admission-control). |
| GET | `/agent/wireguard` | read | Tunnel status ([§6.3](#63-verifying-connectivity)). |
| PUT | `/agent/network` | admin | Push proxy groups + generation. |
| PUT | `/agent/config` | admin | Push a signed fleet-config bundle (superset of network). |
| PUT | `/agent/backup-targets` | admin | Define named S3-compatible backup targets. |
| GET | `/agent/backup-targets` | read | List the configured targets (credentials are never returned). |
| PUT | `/agent/webhooks` | admin | Register the event webhook URL. |
| POST | `/agent/rotate-key` | admin | Rotate the agent's API/identity key. |
| POST | `/agent/upgrade` | admin | Self-update the agent. |
| GET | `/agent/host-restart` | read | Whether the host needs a restart, and when it is planned ([§18.6](#186-planned-host-restarts)). |
| PUT | `/agent/host-restart` | admin | Move the planned host restart. |
| POST | `/agent/decommission` | admin | Wipe everything. |
| GET | `/agent/logs` | admin | The agent's own logs. |
| GET | `/operations/{id}` | read | Operation status ([§9.3](#93-long-running-operations)). |

### 10.1 `GET /agent/info`

<!-- fixture: agent_info type=AgentInfo -->
```json
{
  "agent_id": "agt_01HZXK3M9P",
  "version": "0.1.0",
  "api_versions": ["v1"],
  "time": "2026-09-20T15:04:05Z",
  "uptime_s": 86400,
  "labels": { "pool": "default", "region": "nyc3", "tier": "standard", "disk_backend": "xfs-data-disk" },
  "public_keys": {
    "sign": "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=",
    "enc": "AclmB//JPxf0x0FMvs9WKouxgBwKYIBn+6qEmfh3bS0=",
    "wg": "3nGz0fZq0kP1Y0m0bC6gQ0y4e2s0mQ0h0V0m0m0m0m0=",
    "tls_spki": "sha256:01ce8340469c784d6b3aa0a2e59647f213805173b4c31a2f7757655435b66320"
  },
  "tunnel": { "mode": "wireguard", "ip": "10.77.0.7" },
  "capabilities": {
    "compose": true, "wireguard": true, "disk_quota": true, "backup": true, "cgroup_v2": true, "exec": false,
    "allow_setuid": false, "nested_containers": false
  },
  "features": ["compose", "wireguard", "quota", "backup", "proxy-groups"],
  "host": {
    "hostname": "agent-nyc3-01", "os": "ubuntu 24.04", "kernel": "6.8.0-45-generic", "arch": "amd64",
    "cpu_count": 4, "memory_bytes": 8589934592, "disk_bytes": 107374182400,
    "podman_version": "5.0.3", "provider": "digitalocean"
  },
  "applied_generation": 42
}
```

Use it to verify the pin and keys after registration, to discover capabilities (for instance, do not offer disk limits to tenants when `disk_quota` is false), and to learn the `enc` key for sealing. `disk_quota` is true only when the quota filesystem has project quotas; `allow_setuid` and `nested_containers` say whether the operator allowed those features locally (`nested_containers` also needs the host preflight to pass: `/dev/fuse`, `/dev/net/tun`, user namespaces). They are the ceiling: the request is admitted only if your fleet config's `feature_flags` enable the feature too ([§12.5](#125-confinement-profiles-nested-containers-and-setuid)).

### 10.2 `GET /agent/health`

<!-- fixture: agent_health type=Health -->
```json
{
  "status": "ok",
  "checks": {
    "podman": { "ok": true },
    "wireguard": { "ok": true, "last_handshake": "2026-09-20T15:03:58Z" },
    "fleet_config": { "ok": true, "applied_generation": 42 },
    "disk": { "ok": true }
  },
  "degraded_reasons": []
}
```

`status` is `ok`, `degraded` (serving, but something is wrong), or `failing` (Podman unreachable). `checks` currently has `podman`, `wireguard` (not ok when the last handshake is older than 3 minutes), `fleet_config` (the applied generation) and `disk` (disk pressure). `degraded_reasons` are human-readable strings (`"tunnel handshake stale"`, `"disk pressure"`, `"podman unreachable"`, a version below the fleet's `min_agent_version`, a clock more than 30 s off the CP's) — show them, don't parse them; use the `checks` booleans programmatically. Roll out upgrades and place new deployments only on agents that are `ok`.

### 10.3 `PUT /agent/network` and `PUT /agent/config`

Push fleet configuration directly, instead of waiting for the agent's next pull. The body is the **signed fleet-config bundle** ([§17.1](#171-the-fleet-config-bundle)); `/agent/network` accepts the bundle but applies only its proxy groups and generation. Both are idempotent and declarative.

Responses: `200 {"applied_generation": 43, "changed": true}`; `200` with `"changed": false` if the same generation is already applied; `409 stale_generation` if the bundle is older than the applied generation (`details.applied_generation` says which); `422 invalid_config` if the signature is invalid or a local safety rail rejects it (`details.reason`), in which case the previous config stays in force.

### 10.4 `PUT /agent/backup-targets`

Define named targets (also deliverable in fleet config). See [§16.1](#161-targets-and-recipients).

### 10.5 `PUT /agent/webhooks`

<!-- fixture: webhooks_request type=WebhooksRequest -->
```json
{ "url": "https://cp.example.com/api/agents/events", "events": ["*"] }
```

`events` is optional (default all). The agent will POST signed batches of events ([§15.3](#153-events)). `url` must be HTTPS, and is verified against the CP's certificate pin (or system roots). Redirects are not followed.

### 10.6 `POST /agent/rotate-key`

Rotates the agent's TLS certificate/identity key. The response contains the new pins, and it arrives over the still-valid channel:

<!-- fixture-skip: abbreviated values (...) -->
```json
{ "tls_spki": "sha256:77c0…", "public_keys": { "sign": "…", "enc": "…" }, "effective_at": "2026-09-20T15:10:00Z" }
```

See [§18.3](#183-key-rotation) for the full procedure (your pin must be updated at the same moment).

### 10.7 `POST /agent/upgrade`

<!-- fixture-skip: abbreviated signature value -->
```json
{ "version": "0.2.0", "url": "https://github.com/RestlessDev/simple-container-agent/releases/download/v0.2.0/scagent-0.2.0-linux-amd64.tar.gz",
  "sha256": "…", "signature": "base64 Ed25519 signature by the release key" }
```

`202` + operation. `signature` is the base64 Ed25519 signature by the release key over the ASCII bytes `scagent-release-v1\n<version>\n<sha256 hex>` (no trailing newline; `hack/relwrap` prints the complete request body for each release). The `url` must be HTTPS on GitHub or on the self-hosted release host the agent was installed from (`--release-base`). Add `"allow_downgrade": true` to install an older version. Details in [§18.1](#181-upgrades).

### 10.8 `POST /agent/decommission`

Stops and deletes all stacks, wipes secrets, keys and firewall rules, and leaves the VM ready to destroy or re-register. **Irreversible.** Requires the body `{"confirm": "<agent_id>"}`. Returns `202` + operation.

### 10.9 `GET /agent/logs`

The agent's own structured logs: same NDJSON format and query parameters as deployment logs ([§15.1](#151-logs)) without `service`.

---

## 11. Endpoint reference: deployments

| Method | Path | Role | Description |
|---|---|---|---|
| POST | `/deployments` | admin | Create (and start) a stack, or restore one from a backup. `?dry_run=true`, `?wait=true`. |
| POST | `/compose/validate` | admin | Validate a compose document without side effects (same as `dry_run`). |
| GET | `/deployments` | read | List. Filters `state`, `label`, `hostname`. |
| GET | `/deployments/{id}` | read | Full status. |
| PUT | `/deployments/{id}` | admin | Replace the desired spec. |
| PATCH | `/deployments/{id}` | admin | Narrow live changes. |
| PUT | `/deployments/{id}/hostnames` | admin | Update hostnames. |
| POST | `/deployments/{id}/start` | admin | Start. Optional `?service=`. |
| POST | `/deployments/{id}/stop` | admin | Stop (frees CPU/memory). Optional `?service=`. |
| POST | `/deployments/{id}/restart` | admin | Restart. Optional `?service=`. |
| POST | `/deployments/{id}/redeploy` | admin | Re-pull images and recreate. |
| DELETE | `/deployments/{id}` | admin | Remove every trace. `?purge_volumes=true` (default). |
| POST | `/deployments/{id}/exec` | admin | One-off command. **Disabled by default.** |
| GET | `/hostnames` | read | Full hostname → deployment/service/port table. |
| GET | `/hostnames/{name}` | read | Which deployment serves one hostname (exact or wildcard match). |

Logs, metrics, events and backups are documented in [§15](#15-logs-metrics-and-events) and [§16](#16-backups-restore-and-migration).

### 11.1 Creating a deployment

`POST /deployments` — validate, admit, allocate ports, pull images, create and start. Full request example:

<!-- fixture: deployment_create type=DeploymentRequest -->
```json
{
  "deployment_id": "app-7f3a9c",

  "compose": "services:\n  web:\n    image: ghcr.io/acme/web:1.4\n    ports:\n      - \"8080\"\n      - \"9000/udp\"\n    environment:\n      DATABASE_URL: postgres://app:${DB_PASSWORD}@db/app\n    depends_on:\n      db: { condition: service_healthy }\n  db:\n    image: docker.io/library/postgres:16\n    volumes:\n      - pgdata:/var/lib/postgresql/data\n    healthcheck:\n      test: [\"CMD-SHELL\", \"pg_isready -U app\"]\nvolumes:\n  pgdata: {}\n",

  "env": { "APP_ENV": "production" },
  "env_secret": { "sealed": { "v": 1, "enc": "6cIc0NFgK6lVXX-48Z9B2IkWI3nE2FtXny07PpwNywU", "ct": "0I4bA2qdkBGdjZ4Sao47R2oh4PZhsyphGikNOsR7NuXQjhsDap2QEZ2NnhJqjjtHaiHg9mGzKmEaKQ06xHs25Q" } },

  "registry_auth": [
    { "server": "ghcr.io", "sealed": { "v": 1, "enc": "6rcxcxx_puY4MSTYFBHJ1LhBKrmF1dD4oEm7TyU5d3Q", "ct": "A8d_cK32D7JiXq6gJFVI3Lvkn-IDU5KWgVpezO0g4_0Dx39wrfYPsmJerqAkVUjcu-Sf4gNTkpaBWl7M7SDj_Q" } }
  ],

  "resources": { "memory_bytes": 2147483648, "cpu_millicores": 1500, "disk_quota_bytes": 10737418240 },

  "services": {
    "web": {
      "resources": { "memory_bytes": 1073741824, "cpu_millicores": 1000, "layer_quota_bytes": 1073741824 },
      "ports": [
        { "container_port": 8080, "protocol": "tcp", "kind": "http",
          "hostnames": ["blog-7f3a.hosts.example.com", "blog.customer.com"], "groups": ["default"] },
        { "container_port": 9000, "protocol": "udp", "kind": "udp", "groups": ["default"] }
      ]
    },
    "db": { "resources": { "memory_bytes": 1073741824, "cpu_millicores": 500 } }
  },

  "volumes": { "pgdata": { "quota_bytes": 8589934592 } },

  "hostnames": ["blog.customer.com", "www.customer.com"],
  "network": { "egress": "internet" },

  "post_deploy": [
    { "service": "web", "script": "#!/bin/sh\nset -e\n./migrate.sh\n", "timeout_s": 120, "on_failure": "fail_deployment" }
  ],

  "backup": { "target": "b2-main", "schedule": "0 3 * * *", "retain": 7, "consistency": "stop" },

  "start": true,
  "labels": { "tenant": "acme" }
}
```

#### Request fields

| Field | Type | Notes |
|---|---|---|
| `deployment_id` | string, **required** | Your permanent id. |
| `compose` | string, **required** (unless `restore_from`) | A standard compose document as a YAML **string**, ≤ 256 KiB, ≤ 32 services. Portable: it also runs under `podman compose` on a laptop. See [§12](#12-compose-support-and-policy). |
| `env` | object | Non-secret variables for `${VAR}` interpolation. Names `^[A-Za-z_][A-Za-z0-9_]*$`. |
| `env_secret.sealed` | sealed value | Sealed JSON object of secret variables, for interpolation and `secrets:`. |
| `registry_auth[]` | array | `{server, sealed}`: sealed `{"username","password"}` for a registry. Used only when pulling from that registry host (`docker.io` and `index.docker.io` are treated as the same). |
| `resources` | object | **Stack budget**: `memory_bytes`, `cpu_millicores`, `disk_quota_bytes`. Enforced through a parent cgroup and quotas: `disk_quota_bytes` is one XFS project quota shared by the stack's named volumes that have no `quota_bytes` of their own. |
| `services.<name>.resources` | object | Per-service `memory_bytes`, `cpu_millicores`, `cpu_shares`, `pids_limit`, `layer_quota_bytes` (writable-layer disk quota). |
| `services.<name>.profile` | string | `""` (default hardening), `"nested"`: run containers inside this service, or `"builder"`: build images inside it with Buildah ([§12.5](#125-confinement-profiles-nested-containers-and-setuid)). |
| `services.<name>.allow_setuid` | boolean | Turn off `no-new-privileges` for this service so setuid programs such as `sudo` work ([§12.5](#125-confinement-profiles-nested-containers-and-setuid)). |
| `services.<name>.backup_hooks` | object | `{pre: [argv], post: [argv], timeout_s}`: commands run in this service around a `consistency: "hooks"` backup ([§16.3](#163-taking-a-backup)). |
| `services.<name>.ports[]` | array | Per published port: `container_port`, `protocol` (`tcp`/`udp`), `kind` (`http`/`tcp`/`udp`), `hostnames[]` (informational), `groups[]` (proxy groups allowed to reach it, default `["default"]`). |
| `volumes.<name>.quota_bytes` | integer | Disk quota for a named volume (its own XFS project quota, outside the stack's `disk_quota_bytes`). |
| `hostnames[]` | strings | Deployment-level hostnames: default for `http` ports without their own. RFC 1123, lower-cased; a leading `*.` wildcard is allowed. Metadata only ([§13.2](#132-hostnames)). |
| `network.egress` | string | `internet` (default) or `none`. |
| `post_deploy[]` | array | Scripts run **inside containers** after start ([§11.2](#112-post-deploy-scripts)). |
| `backup` | object | Per-deployment backup schedule ([§16.4](#164-scheduling-and-retention)). |
| `start` | boolean | Default `true`. `false` creates the stack without starting it (nothing counts against memory/CPU). |
| `labels` | object | Your metadata (≤ 32 labels, key ≤ 63 chars, value ≤ 253). Filterable in `GET /deployments`. |
| `restore_from` | object | Create from a backup instead of from `compose` ([§16.5](#166-restore)). |

How the pieces fit together:

- The **overlay** fields (`resources`, `services`, `volumes`, `hostnames`, `network`, `post_deploy`, `backup`) are enforced by the agent on top of compose. They live outside the compose text so you can change them without editing the tenant's YAML, and tenants cannot override them from inside it. Where both exist **the overlay wins**; compose values (`deploy.resources.limits`, `mem_limit`, `cpus`) are treated as *requests* and clamped to the overlay.
- **Mandatory memory limit.** Every service ends up with a memory limit: from `services.*.resources`, else the stack budget divided among services without one, else the agent default (512 MiB). If nothing determines a limit and defaults are disabled, validation fails.
- **Only `ports:` entries are published.** `expose:` and unlisted container ports stay internal to the stack network. Host-port numbers written in the compose file are ignored (the agent allocates them); ranges like `8000-8010` are expanded, subject to the cap of 128 published ports per deployment.
- **Interpolation** resolves `${VAR}`, `${VAR:-default}`, `${VAR:?message}` and `$$` **only** from `env` and `env_secret`. The agent's own environment is never visible.

#### Behavior and ordering

1. **Validate first, side effects later:** parse → interpolate → policy check → capacity check → *then* pull, create and start. Failures name the service and key (`unsupported_key: services.web.privileged`) and leave nothing behind.
2. **Start order** follows `depends_on` (`service_started`, `service_healthy`, `service_completed_successfully`), with a per-service start timeout (default 120 s). A service with no health check counts as ready after it has been running for a couple of seconds without exiting.
3. **Ports are stable** for the life of the deployment: recorded and reserved even while stopped, so your proxy routing survives stop/start, redeploy and reboot.
4. The firewall rules for the stack are applied **before** its containers start, so there is no window with open ports.
5. **Image handling:** images must be fully qualified (`ghcr.io/acme/web:1.4`; short names such as `nginx` are rejected). The agent pulls by tag, resolves the digest, and reports it (`image_digest`), so you can see exactly what runs.

#### Response

`202` with an operation by default; with `?wait=true`, `201` and the deployment once done. The deployment object:

<!-- fixture: deployment type=Deployment -->
```json
{
  "deployment_id": "app-7f3a9c",
  "state": "running",
  "revision": 1,
  "services": {
    "web": { "state": "running", "container_id": "d0f631ca1ddba8db3bcfcb9e057cdc98d0379f1bee00e75a545147a27dadd982", "image": "ghcr.io/acme/web:1.4", "image_digest": "sha256:a43c9bd24f792152f6ffdb375910e128c823cffed4a3762337fb6920d442f404",
             "health": "healthy", "restart_count": 0, "exit_code": null, "oom_killed": false, "started_at": "2026-09-20T15:04:20Z" },
    "db":  { "state": "running", "container_id": "9c0abe51c6e6655d81de2d044d4fb194931f058c0426c67c7285d8f5657ed64a", "image": "docker.io/library/postgres:16", "image_digest": "sha256:26c2bbb3f3c6dcb4fa57bac179f9c022b5b1e6c45e589fea8b04c963c25591ad",
             "health": "healthy", "restart_count": 0, "exit_code": null, "oom_killed": false, "started_at": "2026-09-20T15:04:12Z" }
  },
  "ports": [
    { "service": "web", "container_port": 8080, "protocol": "tcp", "kind": "http", "host_ip": "10.77.0.7", "host_port": 20417,
      "hostnames": ["blog-7f3a.hosts.example.com", "blog.customer.com"], "groups": ["default"] },
    { "service": "web", "container_port": 9000, "protocol": "udp", "kind": "udp", "host_ip": "10.77.0.7", "host_port": 20418,
      "groups": ["default"] }
  ],
  "hostnames": ["blog.customer.com", "www.customer.com"],
  "resources": { "memory_bytes": 2147483648, "cpu_millicores": 1500, "disk_quota_bytes": 10737418240 },
  "disk": { "used_bytes": 734003200, "quota_bytes": 10737418240 },
  "post_deploy": [ { "service": "web", "status": "succeeded", "exit_code": 0 } ],
  "env": { "APP_ENV": "***" },
  "labels": { "tenant": "acme" },
  "backup": { "target": "b2-main", "schedule": "0 3 * * *", "last_backup_at": null },
  "last_error": null,
  "created_at": "2026-09-20T15:04:05Z",
  "updated_at": "2026-09-20T15:04:31Z"
}
```

In v0.1 `GET /deployments/{id}` does not fill `disk` (use the deployment metrics, [§15.2](#152-metrics)) or `post_deploy` (script results are in the operation result); every other field above is returned. `env` lists your variable names with values redacted as `"***"`, and `backup` appears when the deployment has a backup schedule.

**`host_ip` and `host_port` are what your proxy connects to.** In the default `wireguard` data path, `host_ip` is the agent's tunnel IP; in `direct` mode it is the VM's own address. Persist `(deployment_id, service, container_port, protocol) → (host_ip, host_port)` in your routing table.

#### Dry run

`POST /deployments?dry_run=true` (or `POST /compose/validate` with `{"compose": "...", "env": {...}}`) performs everything except side effects and returns:

<!-- fixture: dry_run_result type=DryRunResult -->
```json
{
  "valid": false,
  "violations": [
    { "rule": "privileged", "service": "web", "path": "services.web.privileged", "message": "privileged containers are not allowed" }
  ],
  "normalized": { "services": { "web": { "image": "ghcr.io/acme/web:1.4", "privileged": true } } },
  "budget": { "memory_bytes": 2147483648, "cpu_millicores": 1500, "disk_bytes": 10737418240 },
  "ports": 2,
  "warnings": ["services.web.deploy.replicas ignored"],
  "capacity": { "fits": true }
}
```

Use it for user-facing validation ("your compose file uses unsupported feature X") before committing to a placement. **A dry run also checks capacity**, but it holds no reservation; a real create can still lose a race.

#### Common errors on create

| Status / code | When |
|---|---|
| `400 invalid_body` / `invalid_compose` | Malformed JSON, unknown fields, unparsable YAML, bad interpolation (`${VAR:?}` unset). |
| `409 deployment_exists` | The id is taken with a different spec. |
| `409 insufficient_capacity` | Memory, CPU, disk, ports or deployment count would be exceeded ([§14](#14-capacity-and-admission-control)). |
| `409 host_disk_low` | Free disk is below the safety threshold. |
| `422 policy_violation` | One or more compose keys are not allowed. **All** violations are listed in `details.violations`. |
| `422 image_pull_failed` | Image not found or credentials rejected. The error names the image, never credentials. |
| `422 post_deploy_failed` | A post-deploy script with `on_failure: fail_deployment` failed (the stack is stopped and rolled back). |
| `503 not_ready` | Agent starting or degraded. |

Failed creates **clean up everything they created** (containers, networks, volumes, secrets, ports); the operation carries the error.

### 11.2 Post-deploy scripts

<!-- fixture-skip: fragment of a request body -->
```json
"post_deploy": [
  { "service": "web", "script": "#!/bin/sh\nset -e\n./migrate.sh\n", "timeout_s": 120, "on_failure": "fail_deployment", "run": "once" }
]
```

| Field | Notes |
|---|---|
| `service` | Required. The service whose container runs the script. |
| `script` | Required. Executed with `sh -c` **inside that container**. There is no host-side scripting, ever. |
| `timeout_s` | Default 120, max 900. |
| `on_failure` | `fail_deployment` (stack stopped, deployment `failed`) or `ignore` (warning in the operation result). |
| `run` | `once` (default: first start only; runs again if the script text changes) or `every_start`. |

The script runs after the service is running and, if it defines a healthcheck, healthy. Scripts run in listed order. Output is capped at 64 KiB per stream and returned in the operation result. If a script hangs past its timeout, the agent gives up on it and — for `fail_deployment` — stops the stack, since the process inside a container cannot be killed separately.

### 11.3 Reading deployments

- `GET /deployments` → `{ "items": [ summary… ], "next": null }`. A summary has `deployment_id`, `state`, `revision`, per-service states, `ports`, `hostnames`, `labels`, `updated_at`. Filters: `state=running`, `label=tenant=acme` (repeatable), `hostname=blog.customer.com`. This endpoint serves the agent's last observed state and is cheap; poll it freely.
- `GET /deployments/{id}` → the full object shown above, refreshed from Podman.
- `GET /hostnames` → the full table for reconciling your proxy, as `{ "items": [ … ], "next": null }` with rows like `{ "hostname": "blog.customer.com", "deployment_id": "app-7f3a9c", "service": "web", "container_port": 8080, "protocol": "tcp", "host_ip": "10.77.0.7", "host_port": 20417 }`.
- `GET /hostnames/{name}` → the same rows for one name; wildcard (`*.hosts.example.com`) entries match.

### 11.4 Lifecycle

| Call | Behavior |
|---|---|
| `POST …/start` | Idempotent. Re-checks capacity (memory/CPU are counted only while running), starts services in dependency order, runs `every_start` scripts. `409 insufficient_capacity` if it no longer fits: nothing is partially started. `?service=web` starts one service. |
| `POST …/stop` | Graceful, in reverse dependency order: SIGTERM, then SIGKILL after the stop timeout (default 10 s or the compose `stop_grace_period`, optional body `{"timeout_s": 30}`, max 300). **Frees memory and CPU; keeps disk, ports and config.** Idempotent. `?service=` supported. |
| `POST …/restart` | Stop then start. |
| `POST …/redeploy` | Re-pulls images (all, or `?service=`) and recreates containers whose image digest changed; keeps volumes, ports and config. Body `{"pull": true}` (default) or `{"pull": false}` to recreate from local images. |
| `DELETE …?purge_volumes=true` | **Removes every trace**: stops services (reverse order), removes containers, networks, volumes and their quota projects (when `purge_volumes`, default true), Podman secrets and materialized configs, images not used by any other deployment, firewall entries, ports, logs, and the database record (a tombstone of id and time is kept 24 h for idempotency). The operation result is `{ "freed_bytes": 734003200, "removed": { "containers": 2, "networks": 1, "volumes": 1, "secrets": 1, "images": 2 } }`. A second delete returns `404`. With `purge_volumes=false` the volumes (and their quota) are kept for manual recovery and reported under `kept.volumes`; everything else is removed. |

All of these return `202` + operation (`?wait=true` supported), except that a no-op may return the operation already `succeeded`.

### 11.5 Update, patch and redeploy

**`PUT /deployments/{id}`** replaces the desired spec (same body as create). The agent diffs the normalized model **per service** (a compose-style config hash) and recreates only services whose configuration changed, in dependency order:

- Volumes are preserved. Volumes removed from the compose file are **kept** (reported as orphaned) unless `?prune_volumes=true`.
- Ports stay stable for unchanged `(service, container port, protocol)` keys; new ones are allocated; removed ones are released.
- Capacity is re-checked for the *delta* (the deployment's own current usage is excluded).
- A failed update **rolls back** to the previous revision (the operation ends `failed` with `result.rolled_back: true` and `error.details.rolled_back: true`); if rollback itself fails the deployment is marked `failed` with `details.rollback_failed: true`.
- Sending an identical spec is a no-op (no revision bump).
- The `deployment_id` in the body must match the path (`400 id_mismatch`).

**`PATCH /deployments/{id}`** makes narrow live changes, with no recreate where the kernel allows:

| You can change | Effect |
|---|---|
| `resources`, `services.*.resources` | Live cgroup update (no restart) where possible. |
| `services.*.ports[].groups` | Firewall update only. |
| `hostnames`, `services.*.ports[].hostnames` | Updates the hostname index; nothing restarts and the firewall is untouched. |
| `labels` | Metadata only. |
| `backup` | Schedule/retention change. |
| `volumes.*.quota_bytes` | Resize in place (no restart). Refused with `400 invalid_request` when the agent has no quota backend (`disk_quota: false`). Shrinking below current usage makes further writes fail. |
| `env` | Merged; requires services to be recreated to take effect. |

Semantics are **JSON Merge Patch (RFC 7396)**: objects merge recursively, `null` deletes a key, arrays replace wholesale, absent keys are unchanged. Anything not in the table above needs `PUT`.

**`PUT /deployments/{id}/hostnames`** is shorthand: body `{"hostnames": ["…"], "services": {"web": {"ports": [{"container_port": 8080, "protocol": "tcp", "hostnames": ["…"]}]}}}`.

### 11.6 `exec`

`POST /deployments/{id}/exec` runs one command in a service. It is **disabled by default** (`features.exec`, settable by fleet config feature flag only if the operator has allowed it locally) and requires an `admin` key. While disabled it returns `403 forbidden` with `details.reason: "feature_disabled"`. `timeout_s` defaults to 30 (max 300); `max_output_bytes` defaults to 65536 (max 1 MiB).

<!-- fixture: exec_request type=ExecRequest -->
```json
{ "service": "web", "cmd": ["sh", "-c", "echo hi"], "timeout_s": 30, "max_output_bytes": 65536 }
```

Result (in the operation): `{ "exit_code": 0, "stdout": "hi\n", "stderr": "", "truncated": false, "timed_out": false }`. The command is an argv array; nothing is interpolated into a shell unless you pass `sh -c` yourself.

---

## 12. Compose support and policy

The agent implements a **subset** of the Compose Specification. Anything outside it fails validation with a named error; **nothing is silently ignored**. The safe way to learn what a given file will do is `dry_run` ([§11.1](#111-creating-a-deployment)).

### 12.1 Supported subset

| Area | Support | Notes |
|---|---|---|
| `services.*.image` | Yes | Must be fully qualified (`registry/repo:tag`). `build:` is rejected. |
| `command`, `entrypoint`, `working_dir`, `user`, `hostname`, `init`, `stop_grace_period`, `stop_signal`, `labels`, `tty`, `stdin_open` | Yes | `user` still runs inside the stack's user namespace (root in the container is not root on the host). |
| `environment` | Yes | `env_file` is rejected (no host files); use `environment` or the API's `env`/`env_secret`. |
| `ports` | Yes | Short and long syntax, TCP and UDP, ranges. Host port and host IP are ignored: the agent allocates them. |
| `expose` | Yes | Internal only. |
| `volumes` | Named volumes and `tmpfs` | Host bind mounts are rejected. `volumes_from` within the stack is allowed. Read-only flags are honored. |
| `configs` | Inline `content:` only | Materialized read-only by the agent. `file:`/external rejected. |
| `secrets` | Sourced from `env_secret` | Mounted through Podman secrets. `file:` rejected. |
| `depends_on` | Yes | `service_started`, `service_healthy`, `service_completed_successfully`. |
| `healthcheck` | Yes | |
| `restart` | Yes | `no`, `always`, `on-failure[:n]`, `unless-stopped`. It decides what happens when a container **exits**. After a **host** restart every container that was running is started again, whatever its policy; one that had already finished stays finished. |
| `networks` | Within the stack | Stack-scoped names, `aliases`, `internal`. `external`, `host`, `none` rejected. Services reach each other by service name. |
| `deploy.resources.limits`, `mem_limit`, `cpus`, `pids_limit` | As requests | Clamped by the overlay and agent policy. |
| `shm_size` | Yes | Size of `/dev/shm` (`1g`, `512m`, bytes); default 64 MiB. Capped by the agent's `limits.max_shm_bytes` (default 2 GiB, `shm_too_large`) and by the service's memory limit, since shared memory counts against it (`shm_exceeds_memory`). Browser desktops typically need `1g`. |
| `deploy.replicas` | Must be 1 | Replicas are not supported. |
| `profiles` | Ignored | All listed services start. |
| `extends`/`include` (local files), `env_file`, `build`, `devices`, `privileged`, `cap_add` (outside allowlist), `security_opt`, `pid`, `ipc`, `uts`, `network_mode`, `sysctls` (outside allowlist), `cgroup_parent`, `runtime`, `userns_mode`, anything `external` | **Rejected** | `422 policy_violation`. |

### 12.2 Container hardening the tenant cannot weaken

Applied to every service regardless of compose content: separate user namespace per deployment (root in the container maps to an unprivileged host range), `cap_drop: ALL` plus a small default add-back set, `no-new-privileges`, default seccomp profile and LSM confinement, PID limit (default 512), mandatory memory limit, container `init`, capped log rotation, and per-stack isolated networks. Only your CP can relax some of this, per service in the overlay and only where the operator allows it ([§12.5](#125-confinement-profiles-nested-containers-and-setuid)); compose text never can.

### 12.3 Input limits

Compose document ≤ **256 KiB**; ≤ **32 services**; ≤ **128 published ports** per deployment; YAML alias expansion is capped (protection against "billion laughs"); total environment size is capped. Per-deployment and per-agent limits are further bounded by capacity ([§14](#14-capacity-and-admission-control)).

### 12.4 Policy violation responses

`422 policy_violation`, with **every** violation, not just the first:

<!-- fixture: error_policy_violation type=ErrorBody -->
```json
{ "error": { "code": "policy_violation", "message": "The compose file violates 2 policy rules",
  "details": { "violations": [
    { "rule": "privileged", "service": "web", "path": "services.web.privileged", "message": "privileged containers are not allowed" },
    { "rule": "bind_mount", "service": "web", "path": "services.web.volumes[0]", "message": "host bind mounts are not allowed" }
  ] } } }
```

`rule` values are stable identifiers you can map to your own user-facing messages: `privileged`, `host_network`, `host_pid_ipc`, `bind_mount`, `docker_socket`, `devices`, `cap_add`, `security_opt`, `sysctls`, `build`, `extends_include_env_file`, `image_required`, `image_ref_invalid`, `registry_not_allowed`, `port_reserved`, `port_privileged`, `ports_limit`, `services_limit`, `network_external`, `volume_driver`, `name_invalid`, `env_too_large`, `unsupported_key`, `restart_invalid`, `shm_too_large`, `shm_exceeds_memory`, `nested_not_allowed`, `setuid_not_allowed`. The last two concern the overlay, not the compose text; their `message` names the gate that failed (`disabled in local config`, `not enabled in fleet config`, `host preflight failed: …`), and a dry run reports them too.

The parser and policy are published as the Go package `pkg/compose` (`compose.Parse`, `compose.Check`, `compose.Policy`), so a linter or another runtime can accept and reject exactly the same files with the same rule ids, without an agent.

### 12.5 Confinement profiles: nested containers and setuid

Two per-service overlay settings relax the hardening of [§12.2](#122-container-hardening-the-tenant-cannot-weaken). Each needs **three gates**: the operator allows it in the agent's local config (`features.nested_containers` / `features.allow_setuid`, default off), your fleet config enables it (`feature_flags.nested_containers` / `feature_flags.allow_setuid`, [§17.1](#171-the-fleet-config-bundle)), and the deployment requests it for a service. Otherwise the request fails with `422 policy_violation` (`nested_not_allowed` / `setuid_not_allowed`). Check `capabilities` in `GET /agent/info` before placing such a stack.

| Setting | `services.<name>.allow_setuid: true` | `services.<name>.profile: "nested"` |
|---|---|---|
| Use | `sudo` inside a workspace | Podman (rootless) inside the container: build images, run a compose stack |
| `no-new-privileges` | off | off (nested Podman uses the setuid `newuidmap`/`newgidmap`) |
| Capabilities | default set | default set **+ `SYS_ADMIN`** (inside the deployment's user namespace only) |
| Devices | none | `/dev/fuse`, `/dev/net/tun` |
| SELinux / AppArmor | default | `label=disable`; AppArmor default unless the operator sets `nested.apparmor_profile` |
| seccomp | default | Podman's default profile (it allows `mount`, `unshare`, `setns`, `pivot_root` to a holder of `SYS_ADMIN`), or the operator's `nested.seccomp_profile` |
| `/proc` masking | default | `/proc/*` unmasked (`/proc/sys` stays read-only) |
| PID limit | default (512) | `limits.nested_pids_limit` (default 4096) unless compose sets `pids_limit` |
| User namespace | 65,536 ids | **5 blocks (327,680 ids)** for the whole deployment |

**Building images: `profile: "builder"`.** A lighter profile for a service that only builds and pushes images with Buildah. Its three gates are the local `features.image_builds`, the fleet flag `feature_flags.image_builds` and the request; a closed gate is `builder_not_allowed`. It adds the capabilities `SYS_CHROOT` and `SETFCAP` (inside the deployment's user namespace) and swaps Podman's AppArmor profile for `scagent-builder`, which allows mounts. Everything else stays at the default: `no-new-privileges`, seccomp, no devices, no `SYS_ADMIN`, one id block. Use the vfs driver and chroot isolation:

```sh
buildah bud --storage-driver=vfs --isolation=chroot -t registry.example.com/app:1 .
buildah push --storage-driver=vfs registry.example.com/app:1
```

The `scagent-builder` profile runs in AppArmor's complain mode, because AppArmor cannot express one of the mounts Buildah makes: its `deny` rules (writes to sensitive `/proc` and `/sys` paths) are enforced, anything else is allowed by AppArmor and limited by the user namespace, capabilities and seccomp. vfs copies every layer in full, so give the service enough disk. Steps in a `RUN` run with the service's own rights.

**Subordinate ids.** In a deployment with a nested service, container ids 0–65,535 are the container's own users and the rest are free for the containers it starts. The nested service gets `SCA_NESTED_SUBID_START` (65536) and `SCA_NESTED_SUBID_COUNT` (262144) in its environment: write them to `/etc/subuid` and `/etc/subgid` for the user that runs Podman (for example `coder:65536:262144`) at container start, rather than hard-coding the numbers.

**Adding the profile later.** A `PUT` that adds `profile: "nested"` to an existing deployment widens its id range in place when the ids after it are free (files keep their owners). When they are taken it fails with `409 conflict`, `details.reason: "idmap_range"`: back the deployment up and restore it as a new one with the profile set. No free range at all is `409 insufficient_capacity` with `details.resource: "idmap"`.

**What stays in place.** The user namespace is the boundary: container root and its `SYS_ADMIN` are root only over the deployment's own ids. Nested containers share the outer container's cgroup (memory, CPU, PIDs) and network namespace, so they cannot exceed its budget or reach anything it cannot (the agent API, the overlay and the metadata address stay closed). What widens is the kernel surface reachable from that service (more syscalls, FUSE, mounts inside the namespace), which is why operators who run untrusted tenants should leave `features.nested_containers` off.

**Turning a gate off later** blocks new requests (create, update, patch, restore). Existing deployments keep the profile they were admitted with until you update them without it.

---

## 13. Ports, hostnames and routing traffic to containers

### 13.1 Published ports

Each published `(service, container_port, protocol)` gets a **host port** from the agent's reserved range (default `20000–39999`), stable for the life of the deployment, reserved even while stopped. Ports reachable on the host are reported as `host_ip:host_port`.

Access control is **by proxy only**. A published port accepts connections from the tunnel peers in the port's proxy group(s), and from nothing else: not other interfaces, not other tenants, not the internet. This holds for TCP and UDP and survives container restarts and reboots.

`kind` (`http`, `tcp`, `udp`) is informational, to help your proxy choose how to handle the port. TCP and UDP on the same container port are separate mappings with separate host ports.

### 13.2 Hostnames

Deployments (or individual ports) may declare public hostnames such as `blog-7f3a.hosts.example.com` or a customer's `blog.customer.com`. **Hostnames are metadata only.** The agent stores and reports them, but does **not** enforce them: any request that arrives through an allowed proxy's tunnel is delivered to the port regardless of `Host` header. They exist so that:

- your proxy's routing table can be rebuilt after a restart from the agent's inventory (`GET /hostnames`),
- operators can see what runs where,
- you can reconcile drift between your database and reality.

They can change at any time (`PATCH` or `PUT …/hostnames`) with no restart and no firewall change. You may ignore the field entirely and keep the mapping in your own database.

### 13.3 Routing HTTP

The reference pattern for the core's reverse proxy (Caddy, Traefik, nginx, HAProxy or your own):

1. **Platform subdomains:** a wildcard DNS record `*.hosts.example.com` points at the core. Assign each deployment or HTTP port a name such as `blog-7f3a.hosts.example.com` and record it as a hostname.
2. **Custom domains:** customers CNAME their domain to a stable name (e.g. `edge.hosts.example.com`), or use A/AAAA records to the core. You verify ownership, add the name to the deployment's hostnames, and the proxy starts routing it.
3. **Routing table:** you own `hostname → (agent tunnel_ip, host_port)`. Regenerate the proxy config on deploy, delete, hostname change and `deployment.ports_changed` events (Caddy admin API, Traefik HTTP provider, or nginx/HAProxy reload).
4. **TLS:** the proxy terminates tenant TLS (wildcard certificate for the platform domain via ACME DNS-01; per-domain certificates for custom domains, ideally with on-demand issuance gated by an "ask" endpoint that checks your hostname table). Traffic then travels as plain HTTP inside the WireGuard tunnel, which is already encrypted and authenticated. Set `X-Forwarded-For`/`X-Forwarded-Proto` yourself.
5. **Stopped stacks:** ports stay reserved, so routes do not change; the proxy can serve a "stopped" page based on your own state.

Because agents admit only your tunnel identities, tenant traffic cannot reach a container without passing through your proxy and its authentication, rate limits and logging.

### 13.4 Raw TCP and UDP

There is no `Host` header for raw TCP/UDP, so hostnames cannot select the container; **ports can**:

- Allocate a **public port per service on the core** (a small, stable range, for example `32000–32999`, unique across the whole core). Forward each (TCP or UDP) with an L4 forwarder (nginx `stream`, HAProxy, Caddy layer4, or nftables DNAT) to that service's `tunnel_ip:host_port`.
- Users connect to `host1.hosts.example.com:32001` and `host2.hosts.example.com:32002`. Both names resolve to the core; **the port alone selects the container**, so the name is cosmetic (per-deployment label, or a single shared name).
- Keep each public port stable for the life of the deployment, so users' connection strings never change.
- TLS-wrapped protocols can additionally be routed by SNI on a shared port (TLS passthrough or stream SNI routing), for example PostgreSQL 17+ clients using `sslnegotiation=direct`.
- Docker publishes ports individually, so keep the public L4 range small, or run the core with host networking (UDP `51820` is needed either way), and open the range in the core host's cloud firewall.

### 13.5 Egress and isolation (what tenants can and cannot reach)

By default containers **can** reach the internet, and **cannot** reach: the host's own addresses (agent API, SSH, Podman socket), the cloud metadata service (`169.254.169.254`, `fd00:ec2::254`, other link-local), private RFC1918/ULA ranges (VPC scanning), your WireGuard overlay (so tenants cannot reach proxies), or other stacks. Set `network.egress: "none"` to remove internet access as well. Each stack has its own Podman network(s); services in a stack reach each other by service name. IPv6 is disabled on container networks in v1.

---

## 14. Capacity and admission control

The agent runs only what fits. Memory is the binding constraint (tens of stacks per host), and users free capacity by **stopping** stacks they are not using. Accounting is by state:

| Resource | Counted against capacity when… |
|---|---|
| Memory, CPU | The deployment is **running** (stack budget, or the sum of service limits). |
| Disk | The deployment **exists**, running or stopped: layer and volume quotas stay reserved. |
| Host ports | The deployment exists: ports stay reserved while stopped. |
| Deployment count | The deployment exists (`limits.max_deployments`, default 50). |

Defaults: memory overcommit 1.0 (none), CPU 4.0x, disk 1.0x, configurable locally. The agent reserves a slice for itself and the OS (default 512 MiB RAM, 1 CPU-equivalent, 10 % disk).

### 14.1 `GET /agent/capacity`

<!-- fixture: agent_capacity type=Capacity -->
```json
{
  "total":     { "memory_bytes": 8589934592, "cpu_millicores": 4000, "disk_bytes": 107374182400, "ports": 20000 },
  "reserved":  { "memory_bytes": 536870912,  "cpu_millicores": 1000, "disk_bytes": 10737418240 },
  "committed": {
    "running": { "memory_bytes": 4294967296, "cpu_millicores": 3000, "deployments": 9 },
    "disk":    { "running_bytes": 21474836480, "stopped_bytes": 5368709120 },
    "ports":   200
  },
  "free":      { "memory_bytes": 3758096384, "cpu_millicores": 9000, "disk_bytes": 69793218560, "ports": 19800 },
  "deployments": { "total": 12, "running": 9, "stopped": 3, "max": 50 }
}
```

`free` is what a *new* or *started* deployment can use now (`free.cpu_millicores` reflects the CPU overcommit factor).

### 14.2 Insufficient capacity

`POST /deployments` and `POST …/start` (and updates that grow a deployment) return:

<!-- fixture: error_insufficient_capacity_start type=ErrorBody -->
```json
{ "error": { "code": "insufficient_capacity", "message": "Not enough memory to start this deployment",
  "details": { "resource": "memory", "required": 2147483648, "available": 1073741824,
               "running_deployments": ["app-a1", "app-b2", "app-c3"] } } }
```

`details.resource` is `memory`, `cpu`, `disk`, `ports`, `deployments` or `idmap` (no free user-namespace id range, [§12.5](#125-confinement-profiles-nested-containers-and-setuid)). **Nothing is partially created or started.** Your options, in order of preference: place the deployment on another agent; tell the user "stop something to start this" (the response lists running deployments); or archive an idle stack (back up, delete, restore later, which is also how migration works).

### 14.3 Placement guidance

- Choose an agent using `GET /agent/capacity` (or the capacity summary in heartbeats). Filter by labels (`region`, `tier`) and by `capabilities` from `/agent/info` (for example `disk_quota`).
- Placement is **advisory**: capacity can change between your check and your create, so always handle `409 insufficient_capacity` by retrying elsewhere.
- Run `dry_run` first to get the exact resource budget the deployment would consume.

### 14.4 Disk-pressure protection

When free disk drops below a threshold (`disk.low_free_percent`, default 10 %) the agent **refuses new deployments and starts** (`409 host_disk_low`), emits a `host.disk_low` event (`data.level`: `low` or `critical`, `data.free_percent`, `data.pruned_image_bytes`) once per episode, and prunes unused images. The critical threshold (`disk.critical_free_percent`, default 3 %) is reported as `level: critical`. With the agent-local `disk.pressure_policy: "stop_largest"`, entering critical pressure (still critical after the image prune) also **stops the running deployment using the most disk**, once per critical episode, and the event carries `data.stopped_deployment_id`; stopping halts growth but frees nothing (volumes stay), so free space and start it again. The default policy `refuse` never stops anything.

---

## 15. Logs, metrics and events

### 15.1 Logs

`GET /deployments/{id}/logs`

| Parameter | Default | Meaning |
|---|---|---|
| `service` | all | One service; omit to interleave all services by timestamp. |
| `tail` | 200 | Last N lines (`all` for everything retained). |
| `since`, `until` | none | RFC 3339 timestamps or Unix seconds. |
| `timestamps` | `true` | Include `ts`. |
| `stream` | `stdout,stderr` | Comma-separated subset. |
| `follow` | `false` | Keep the connection open and stream new lines. |

Response `Content-Type: application/x-ndjson`, one JSON object per line:

```
{"ts":"2026-09-20T15:04:22.118Z","service":"web","stream":"stdout","line":"listening on :8080"}
{"ts":"2026-09-20T15:04:23.001Z","service":"db","stream":"stderr","line":"LOG:  database system is ready to accept connections"}
```

- `Accept: text/event-stream` with `follow=true` streams Server-Sent Events instead (`data: {…}` per line).
- Logs of a stopped container remain available until the deployment is deleted.
- Lines longer than 1 MiB are truncated with a `… [truncated]` suffix; invalid UTF-8 is replaced. Treat `line` as untrusted user data when rendering it.
- Each container's log is capped (50 MiB by default, local `logs.max_size`), so a chatty container cannot fill the disk. When the log reaches the cap Podman starts it over, and the older lines are gone: collect logs you must keep with `follow=true`. The cap is set when a container is created, so containers created by an agent before v0.2 get it on their next `redeploy`.
- A follow stream ends when the client disconnects, the deployment is deleted, or after at most one hour. Reconnect with `since=<last ts>`.
- The agent's own logs: `GET /agent/logs` (admin).

### 15.2 Metrics

Collected every 5 seconds (configurable) from `/proc`, cgroups, `statfs` and Podman.

| Endpoint | Returns |
|---|---|
| `GET /metrics/host` | Latest host sample. |
| `GET /metrics/host/history?from=…&to=…&resolution=60s` | History: 24 h at 5 s resolution, downsampled to 1 minute for 7 days, kept in the agent so you can catch up after an outage. |
| `GET /metrics/deployments` | Latest sample for every deployment. |
| `GET /deployments/{id}/metrics` | Latest per service. `…/metrics/history` as above. |
| `GET /metrics/prometheus` | Prometheus text exposition (`text/plain; version=0.0.4`) for host and deployments. |
| `GET /metrics/stream` | Server-Sent Events with live samples. |

Representative host sample (fields may be added over time):

<!-- fixture: host_sample type=HostSample -->
```json
{
  "time": "2026-09-20T15:04:05Z",
  "cpu": { "percent": 23.5, "per_core": [30.1, 20.0, 22.2, 21.7], "load1": 0.8, "load5": 0.7, "load15": 0.6 },
  "memory": { "total_bytes": 8589934592, "used_bytes": 3221225472, "available_bytes": 5368709120, "swap_used_bytes": 0 },
  "disks": [ { "mount": "/var/lib/containers", "total_bytes": 107374182400, "used_bytes": 26843545600, "inodes_used": 210000, "inodes_total": 52428800 } ],
  "network": { "rx_bytes": 123456789, "tx_bytes": 98765432, "rx_bps": 12000.0, "tx_bps": 8000.0 },
  "tunnel": { "rx_bytes": 1048576, "tx_bytes": 2097152 },
  "allocated": { "memory_bytes": 4294967296, "cpu_millicores": 3000, "disk_bytes": 26843545600, "ports": 200 },
  "containers": { "running": 14, "stopped": 5, "unhealthy": 0 }
}
```

Representative per-deployment sample:

<!-- fixture: deployment_sample type=DeploymentSample -->
```json
{
  "deployment_id": "app-7f3a9c",
  "time": "2026-09-20T15:04:05Z",
  "services": {
    "web": { "state": "running", "cpu_percent": 12.5, "memory_bytes": 268435456, "memory_limit_bytes": 1073741824,
             "net_rx_bytes": 1048576, "net_tx_bytes": 2097152, "block_read_bytes": 0, "block_write_bytes": 4096,
             "pids": 23, "restarts": 0, "oom_killed": false, "health": "healthy" }
  },
  "disk": { "used_bytes": 734003200, "quota_bytes": 10737418240 }
}
```

Notes: `cpu_percent` is relative to one core (a service using two cores fully shows about 200). Network counters are cumulative and reset when a container is recreated, as Prometheus counters do. Stopped services report zeros with `state: "stopped"`.

**Prometheus** series use the names `scagent_host_*`, `scagent_container_*` and `scagent_deployment_*`, with the labels `deployment` and `service` only (no user-supplied text, to keep cardinality bounded). Point Prometheus at each agent through the tunnel, using an `read-only` key and a small signing proxy or exporter, since Prometheus itself cannot sign requests.

**Push option:** if you would rather not poll every agent, fleet config may carry a `metrics_url`; the agent then pushes compact batches to it, signed like heartbeats.

### 15.3 Events

`GET /events?since=<seq>&follow=false` — NDJSON of lifecycle events, in order. `GET /deployments/{id}/events` filters to one deployment. Each event:

<!-- fixture: event type=Event -->
```json
{ "seq": 10412, "type": "service.died", "time": "2026-09-20T15:04:41Z",
  "deployment_id": "app-7f3a9c", "service": "web",
  "data": { "exit_code": 137, "oom_killed": true } }
```

- `seq` increases monotonically (and survives agent restarts); use it as your cursor. `follow=true` streams. To resume: pass `since` = the last `seq` you processed.
- Events are persisted (a ring of about 10 000 events or 7 days; finished operations are also kept for 7 days). If you fall behind further than that, you will miss some: **re-list deployments to resynchronize**. An `overflow` event may tell you a follow stream was dropped for being too slow.
- Payloads carry identifiers, names, states and exit codes only; never secrets, environment values or log text.

| Type | Meaning |
|---|---|
| `deployment.created`, `deployment.state_changed`, `deployment.deleted` | Lifecycle. |
| `deployment.ports_changed` | Host ports changed (new or removed mappings). Rebuild proxy routes. |
| `operation.finished` | An operation reached `succeeded`/`failed` (`data.operation_id`, `data.state`). |
| `service.started`, `service.died`, `service.oom`, `service.unhealthy`, `service.crashloop` | Container-level events, with `service` set. `service.died` carries `data.exit_code` and `data.oom_killed`. When the kernel killed a process of the container for memory during that run, `service.oom` follows it. All but `crashloop` carry `data.container_id`. They are reported for managed containers whether the stop was intended (stop, update) or not. `crashloop`: restarts are backing off exponentially (1 s → 5 min); after repeated failures the deployment is marked crashlooping until you act. |
| `quota.exceeded` | A volume hit its disk quota (usage ≥ 99 % of the limit; once per episode, re-armed below 90 %). `data`: `scope` (`volume` for a volume's own `quota_bytes`, `stack` for the shared `disk_quota_bytes`), `volume` (scope `volume` only), `used_bytes`, `quota_bytes`. Writable-layer quotas are not enforced, so they never fire. |
| `host.disk_low` | Free disk crossed the threshold. |
| `backup.completed`, `backup.failed` | Scheduled or requested backups (`data.backup_id`, `data.target`; completed adds `bytes`, `volumes`, `duration_s`, `restarted`). |
| `config.applied` | A fleet-config generation was applied (`data.generation`). |
| `agent.upgraded` | Self-update finished. |
| `host.restart_needed` | An installed update needs a host restart. `data` is the `host_restart` object of [§18.6](#186-planned-host-restarts), as for the next two. |
| `host.restart_scheduled` | A host restart was planned or moved (`data.scheduled_at`, `data.latest_at`, `data.scheduled_by`). |
| `host.restarting` | The host is about to restart. |
| `host.restarted` | The host is back, whatever restarted it. `data`: `planned`, `booted_at`, `deployments` (`total`, `running`, `degraded`), `not_running` (ids of deployments that did not come back completely). |

#### Webhooks

Register a URL with `PUT /agent/webhooks` (or `webhook_url` in fleet config) to be told immediately about crashes and OOMs. The agent `POST`s batches:

<!-- fixture-skip: abbreviated values (...) -->
```json
{ "agent_id": "agt_01HZXK3M9P", "events": [ { "seq": 10412, "type": "service.oom", "time": "…", "deployment_id": "app-7f3a9c", "service": "web", "data": { "container_id": "4f1c…" } } ] }
```

Headers: the same four `X-SCA-*` headers as [§7.2](#72-request-signing), signed with the **agent's** identity key (`X-SCA-Key-Id` = `agent_id`), so you can authenticate the sender. Rules:

- **At-least-once delivery.** Deduplicate by `(agent_id, seq)`. Events arrive in `seq` order per agent.
- Reply `2xx` to acknowledge. `5xx` and `429` are retried with exponential backoff (1 s up to 5 min, with jitter, honoring `Retry-After`). Other `4xx` responses drop the batch and count it as rejected, so return `2xx` for events you want to ignore.
- The agent follows no redirects, requires HTTPS pinned to your CP's certificate (or system roots), times out after 10 s, batches up to 50 events or 1 second, and never blocks the workload on a slow webhook. The queue is bounded (about 10 000 events, after which the oldest are replaced by a synthetic `events_dropped` notice).
- Webhooks are an optimization: your correctness must not depend on them. Combine them with the periodic reconciliation in [§19](#19-reliability-patterns-for-your-control-plane).

---

## 16. Backups, restore and migration

Local disk is the primary persistence layer; the object store is for **portability and disaster recovery**: parking a deployment cheaply, moving it to another host, or recovering after a lost VM.

### 16.1 Targets and recipients

Targets are S3-compatible endpoints (AWS S3, Backblaze B2's S3 API, Cloudflare R2, Wasabi, MinIO), defined by name, either fleet-wide in fleet config or with `PUT /agent/backup-targets`:

<!-- fixture-skip: abbreviated credentials -->
```json
{
  "targets": {
    "b2-main": {
      "endpoint": "https://s3.us-west-004.backblazeb2.com",
      "region": "us-west-004",
      "bucket": "acme-backups",
      "prefix": "prod",
      "path_style": false,
      "sealed_credentials": { "v": 1, "enc": "…", "ct": "…" },
      "recipients": [
        { "kid": "app-1",    "pub": "base64 X25519 public key" },
        { "kid": "recovery", "pub": "base64 X25519 public key (offline key)" }
      ]
    }
  }
}
```

- **Credentials** are sealed ([§8.2](#82-algorithm-hpke-rfc-9180-base-mode)) and stored encrypted at rest; they are unsealed only when a backup, restore, verify, listing or delete runs. Plain-HTTP endpoints are refused unless the operator has allowed them locally (`backup.allow_insecure_endpoint`, for MinIO in development). Targets in fleet config are stored the same way as targets pushed with `PUT /agent/backup-targets`.
- **Recipients** are the public keys that can unwrap each backup's data key. **Strongly recommended: two recipients**, your app-level key plus a **second, offline recovery key** stored outside your normal secret storage, so losing your CP's key does not strand every backup. An operator can also set `backup.recovery_public_key` locally, which is added to every backup as recipient `recovery`. Recipients can also be supplied per backup request (per-tenant keys are possible without any format change). `pub` is a base64 X25519 public key (standard or URL alphabet, padded or not).
- The agent always encrypts client-side. **A leaked bucket or object-store credential yields only ciphertext**, and agents never hold recipient private keys, so a compromised agent cannot decrypt other deployments' backups.

### 16.2 What a backup contains

```
<prefix>/<deployment_id>/<backup_id>/
  manifest.json            plaintext: format version, agent version, created_at, sha256 of every part,
                           wrapped data keys (one per recipient); authenticated
  spec.json.enc.000        encrypted: normalized compose, overlay, hostnames, port *requests* (not host ports),
                           post_deploy, image references and digests (stream "spec")
  secrets.json.enc.000     encrypted: the deployment's secrets, so a restore works without you re-sending them
                           (stream "secrets")
  volumes/<name>.tar.zst.enc.000 …    encrypted, chunked, one object set per volume (stream "volume:<name>")
```

- **Image layers are not backed up.** The manifest records references and digests; the restoring host pulls them (registry credentials are in `secrets.json.enc`, or you re-supply them).
- **Host-specific details** (host ports, IPs, container IDs) are deliberately excluded: the target host allocates its own.
- The data is streamed (`tar | compress | encrypt | multipart upload`), so a large volume needs little local scratch space. Ownership is stored relative to the container's ID map, so a backup restores correctly on a host that maps IDs differently.

#### `manifest.json` format

The manifest is the only plaintext object. **You need to read it** (to find the wrapped data key for your recipient key), and the format is part of the API contract:

<!-- fixture: backup_manifest type=BackupManifest -->
```json
{
  "v": 1,
  "backup_id": "2026-09-20T03-00-00Z",
  "deployment_id": "app-7f3a9c",
  "agent_id": "agt_01HZXK3M9P",
  "agent_version": "0.1.0",
  "created_at": "2026-09-20T03:00:12Z",
  "consistency": "stop",
  "cipher": "aes-256-gcm-chunked-v1",
  "chunk_size": 1048576,
  "compression": "zstd",
  "recipients": [
    { "kid": "app-1",    "enc": "HOYG_93ZnnTqAD7Ogw-O4zsqZFbrTQJXtjQywjIeQPU", "ct": "cC3ZM5LjDKiLFsnVw-jJRpKzQo7lCBBlJ9ri5N0I3hdwLdkzkuMMqIsWydXD6MlG" },
    { "kid": "recovery", "enc": "XmKwjfIXvmXUaHffC4WUvnb9prWfrZcbDkJIBuJlgXg", "ct": "my7YTZ2apYhyAM5qFszwj4L4DqufLdf5Yjq-eSV--8KbLthNnZqliHIAzmoWzPCP" }
  ],
  "parts": [
    { "name": "spec.json.enc",                     "size": 4112,      "sha256": "59e0a3cc7a0c45f96735bf1f06325db90b4bb742f257df12b6b18df3d2126499" },
    { "name": "secrets.json.enc",                  "size": 1088,      "sha256": "474d3c9a0b52b768b7c54affb2c386a921a6b33007109c70be7b536eba176bb4" },
    { "name": "volumes/pgdata.tar.zst.enc.000",    "size": 67108864,  "sha256": "8f74d8eb6bd64d4e823757bdecff2fbe245673f3c79edb092baef88396eb02e0" },
    { "name": "volumes/pgdata.tar.zst.enc.001",    "size": 12582912,  "sha256": "8e60de76de0c6c50e0f02043d9bfd32ba53b5f0ac0aa06faeb4e3a5cc51f0435" }
  ],
  "volumes": [ { "name": "pgdata", "parts": ["volumes/pgdata.tar.zst.enc.000", "volumes/pgdata.tar.zst.enc.001"] } ],
  "mac": "NIpin1zu0DLD6HBuxH2b-vsA-0JQsBjdllQ1ylDLg24"
}
```

- **Data key wrapping (`recipients[]`).** The 32-byte data key is wrapped to each recipient public key with HPKE (same suite as [§8.2](#82-algorithm-hpke-rfc-9180-base-mode): DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, base mode) with `info` = `scagent-backup-v1` and `aad` = `<deployment_id>|<backup_id>|data_key`. The plaintext is the raw 32 bytes; `enc` and `ct` are base64url without padding. To restore, you find your `kid`, open the wrap with your private key, and send the result to the restoring agent inside `restore_from.sealed_key` ([§16.6](#166-restore)).
- **Part encryption.** AES-256-GCM in 1 MiB plaintext chunks. Each stream (`spec`, `secrets`, and each volume) uses its own key `HKDF-SHA256(ikm = data_key, salt = empty, info = "scagent-part-v1|" + stream)` where `stream` is `spec`, `secrets` or `volume:<name>`; the 12-byte nonce is four zero bytes followed by the 8-byte big-endian chunk index (counting continues across a volume's parts); the AAD is `<backup_id>|<stream>|` followed by the single byte `F` for the final chunk of the stream or `M` otherwise (so truncation is detected). A volume stream is `tar | zstd | encrypt`, cut into parts of up to 64 MiB of ciphertext (`part_size`), named `.000`, `.001`, …
- **Authentication of the manifest (`mac`).** `HMAC-SHA256` keyed with `HKDF-SHA256(ikm = data_key, info = "scagent-manifest-mac-v1")` over the canonical JSON of the manifest with the `mac` **and `recipients`** fields removed (canonicalization exactly as in [§17.1](#171-the-fleet-config-bundle)). Only someone holding the data key can check it, so the restoring agent does so after you hand it the key; a tampered manifest, part list or hash list is rejected before any data is decrypted. You do not need to verify `mac` yourself.
- **Recipient rotation:** to add a recipient to an existing backup, unwrap the data key, wrap it for the new recipient (same `info` and `aad`), append the entry to `recipients`, and re-upload `manifest.json`. No data part changes and **`mac` stays valid**, because `recipients` is excluded from the MAC (each wrap is already authenticated by HPKE, with the backup id in its AAD).

### 16.3 Taking a backup

`POST /deployments/{id}/backups`

<!-- fixture-skip: abbreviated values (...) -->
```json
{
  "target": "b2-main",
  "consistency": "stop",
  "recipients": [ { "kid": "app-1", "pub": "…" } ],
  "note": "pre-migration"
}
```

Returns `202` + operation; on success `result` is:

<!-- fixture: backup_result type=BackupResult -->
```json
{ "backup_id": "2026-09-20T03-00-00Z", "target": "b2-main", "bytes": 734003200, "volumes": ["pgdata"], "duration_s": 42, "restarted": true }
```

With `consistency: "hooks"`, `result.hook_warnings` (and the `backup.completed` event's `data.hook_warnings`) lists post hooks that failed; the backup itself completed.

`consistency`:

| Mode | Behavior |
|---|---|
| `stop` **(default)** | Stop the stack (in order), take a local snapshot, **restart the stack**, then upload. Correct for databases; downtime is the snapshot duration (a local copy), not the upload duration. A stack that was already stopped stays stopped. |
| `hooks` | Run each service's `backup_hooks.pre` **in its container** (`pg_dump` into a volume, `redis-cli save`, a flush/lock) while the stack runs, archive, then run every `backup_hooks.post`. Services in name order; a service that is not running is skipped. A failing or timed-out `pre` aborts the backup (the `post` hooks still run); a failing `post` is a warning. Without any `backup_hooks` it behaves like `live`. |
| `live` | Archive running volumes directly. Crash-consistent at best. |

Practicalities: one backup at a time per agent (a second returns `409 backup_in_progress`); `stop` mode stages the encrypted parts on local disk (`backup.staging_dir`, default the system temp directory) and, when a staging dir is configured, refuses with `insufficient_capacity` (`disk`) if it lacks room; uploads honour `backup.bandwidth_limit`; the stack is **always restarted**, even if the backup fails.

`backup_hooks` live in the deployment overlay (`services.<name>.backup_hooks`, [§11.1](#111-creating-a-deployment)), so tenants cannot change them from compose. Each hook is an argv run with exec, not a shell, unless the argv names one; `timeout_s` (default 300, max 3600) applies to each hook. Example:

<!-- fixture-skip: overlay fragment -->
```json
"services": { "db": { "backup_hooks": {
  "pre":  ["sh", "-c", "pg_dump -U postgres -Fc app > /var/lib/postgresql/data/backup.dump"],
  "post": ["rm", "-f", "/var/lib/postgresql/data/backup.dump"],
  "timeout_s": 600 } } }
```

### 16.4 Scheduling and retention

Per-deployment, in `backup` (on create or `PATCH`): `{ "target": "b2-main", "schedule": "0 3 * * *", "retain": 7, "consistency": "stop" }`. `schedule` is 5-field cron in **UTC** (`*/N`, lists and ranges supported); `retain` is a count. After each scheduled backup, retention deletes the oldest backup sets of that deployment on the target, never the last remaining one. Scheduled backups use the target's recipients (and the local recovery key), so configure `recipients` on the target. Results appear as `backup.completed`/`backup.failed` events and update `backup.last_backup_at` on the deployment. A scheduled run missed because the agent was down is run once at startup if it is less than an hour late. You may instead drive backups yourself with the API.

### 16.5 Listing and deleting backups

Roles: `GET` calls need `read`; `POST` and `DELETE` (backups, verify) need `admin`. Listing items are `{"deployment_id", "backup_id", "created_at", "bytes", "target"}` (newest first) inside the usual `{items,next}` envelope; both listings read the manifests in the bucket. `DELETE` returns `202` + a `backup.delete` operation whose result is `{"backup_id", "deployment_id", "target", "objects", "bytes"}`; deleting a backup that does not exist fails the operation with `not_found`.

| Call | Description |
|---|---|
| `GET /deployments/{id}/backups[?target=b2-main]` | The deployment's backups under `<target prefix>/<deployment_id>/`, on one target or on every configured target. |
| `GET /backups?target=b2-main&prefix=prod/app-7f3a9c/` | List or discover backups directly in a target: this is how you find backups to restore on a **different** host. `prefix` is an object-key prefix at any depth (default: the target's prefix). |
| `DELETE /backups/{backup_id}?target=b2-main&deployment_id=app-7f3a9c` | Delete a backup's objects (manifest first, so it disappears atomically). `DELETE /deployments/{id}/backups/{backup_id}?target=b2-main` is the same call. |

### 16.6 Restore

Restore is a create: `POST /deployments` with `restore_from` instead of `compose`.

<!-- fixture: restore_request type=DeploymentRequest -->
```json
{
  "deployment_id": "app-7f3a9c-new",
  "restore_from": {
    "target": "b2-main",
    "backup_id": "2026-09-20T03-00-00Z",
    "source_deployment_id": "app-7f3a9c",
    "sealed_key": { "v": 1, "enc": "qmPtT84E1BGcivvjET14qKdGR-MiQtwRUxQKandZasw", "ct": "hMbaCgK_9XkqjJpTn50YO7RloJC6yvhuxFBECPckVwGExtoKAr_1eSqMmlOfnRg7tGWgkLrK-G7EUEQI9yRXAQ" }
  },
  "overrides": { "hostnames": ["blog.customer.com"], "resources": { "memory_bytes": 2147483648 }, "env": { "APP_ENV": "production" } },
  "start": true
}
```

- **The key handshake:** the CP downloads (or asks any agent to list) the `manifest.json`, **unwraps the data key** with its private recipient key, and sends it to the restoring agent **sealed to that agent's `enc` key** (`sealed_key`, [§8.2](#82-algorithm-hpke-rfc-9180-base-mode)). The bucket alone is useless; the agent never holds your private key.
- The agent capacity-checks first (disk for volumes; memory/CPU if starting), downloads and **verifies** every part (per-part SHA-256 and the authenticated manifest), recreates volumes with their quotas, extracts into a temporary directory and swaps it in only when complete, pulls images, creates the stack with **fresh ports**, applies overrides, runs `post_deploy` per its `run` policy, and starts it.
- `start` defaults to `true`, as for any create. The operation result (and the `?wait=true` response) is the new deployment object, with the new `ports` for you to route to. A failed or truncated restore leaves nothing behind; an integrity failure is `backup_verification_failed`, an unopenable `sealed_key` is `422 invalid_sealed_value`.
- `post_deploy` scripts with `run: once` run again on the restored deployment (it is a new deployment id); make them idempotent.
- Only the deployment's hostnames, resources and env may be overridden (in `overrides`); everything else comes from the backup.
- Verify without restoring: `POST /deployments/{id}/backups/verify` with body `{"target": "b2-main", "backup_id": "2026-09-20T03-00-00Z", "sealed_key": {…}}` (AAD `<deployment_id>|restore_key`, `deployment_id` being the path id) downloads and decrypts every part to nowhere and returns an operation whose result is `{"ok": true, "parts": 4, "bytes": 79691776}`. Run it regularly to prove recoverability.

### 16.7 Migration recipe (CP-orchestrated)

1. `POST /deployments/{id}/backups` on the **old** agent with `consistency: stop`; wait for the operation.
2. Unwrap the data key from the manifest; `POST /deployments` with `restore_from` on the **new** agent; it returns the new host ports.
3. Update your proxy routing to the new `(tunnel_ip, host_port)`; verify health.
4. `DELETE /deployments/{id}` on the old agent (purges everything).

For minimal downtime, do a first `live` backup and restore to pre-seed the new host, then a short `stop` final sync (incremental backups are planned for a later version). **Archive/unarchive** to free host disk is steps 1 and 4 now, step 2 later.

---

## 17. Fleet configuration and proxy groups

Each app runs many agents and adds more as capacity grows. Fleet-wide settings, above all the **proxy groups** that decide who may reach published ports, must reach every agent reliably and safely, including agents that are offline or brand new.

### 17.1 The fleet-config bundle

A JSON document **signed by a CP key**:

<!-- fixture: fleet_config type=FleetConfig -->
```json
{
  "generation": 42,
  "issued_at": "2026-09-20T15:00:00Z",
  "cp_keys": [
    {
      "id": "k2",
      "ed25519": "096kPOINxudttfXjzmEe1LDH1QRtF3bx8iI31QPBU68=",
      "role": "admin"
    },
    {
      "id": "k1",
      "ed25519": "4wcYsZ3lG0v+kLpySep5/9tVCt2J//MOVcOG6Csv9y8=",
      "role": "admin"
    },
    {
      "id": "mon",
      "ed25519": "kCKXe7XhvzYUFc0QjBfufvgipp/efTVBxnerghAl+FQ=",
      "role": "read-only"
    }
  ],
  "cp_tls_client_spki": [
    "sha256:37b490bdfad4e92b9db69cfb84aca2bfb1926073feb8775e27990cb07fea07c3",
    "sha256:7a091ac4f56edeb631f2082cdbf91a65e4ec5a8bc3689442053c88a76530ddf3"
  ],
  "data_path": "wireguard",
  "overlay": {
    "cidr": "10.77.0.0/16",
    "listen_port": 51820
  },
  "core_endpoint": "core.example.com:51820",
  "proxy_groups": {
    "default": [
      {
        "name": "core-1",
        "wg_public_key": "R7/pFlvCySvXujLmjjEa7PweHX61GjSclij11C8eyHI=",
        "tunnel_ip": "10.77.1.5",
        "api": true
      }
    ],
    "eu-edge": [
      {
        "name": "edge-eu-1",
        "wg_public_key": "tJrNgm49zCa/atlY/G+M7f755I/ZbocYsVBbej7SwOE=",
        "tunnel_ip": "10.77.2.5"
      }
    ]
  },
  "api_sources": [
    {
      "cidr": "198.51.100.0/24"
    }
  ],
  "heartbeat_interval_s": 30,
  "min_agent_version": "0.1.0",
  "webhook_url": "https://cp.example.com/api/agents/events",
  "metrics_url": null,
  "backup_targets": {
    "b2-main": {
      "endpoint": "https://s3.us-west-004.backblazeb2.com",
      "bucket": "acme-scagent-backups",
      "sealed_credentials": {
        "v": 1,
        "enc": "4PLnwwGv3ty2J0Mm4N0jow5thH9LzDvfA0nM5ucekB4",
        "ct": "VSf3NWqHzsXQYXZzMrr23VKo2YrUaXBL4n5utAOrkudVJ_c1aofOxdBhdnMyuvbdUqjZitRpcEvifm60A6uS5w"
      },
      "recipients": []
    }
  },
  "feature_flags": {
    "exec": false
  },
  "signed_by": "k1",
  "signature": "rW7_x04-zXfMa7PqhSnqtgDWqUsbNtN8Asv11HHqF5mtbv_HTj7Nd8xrs-qFKeq2ANapSxs203wCy_XUceoXmQ"
}
```

| Field | Notes |
|---|---|
| `generation` | Integer that **must strictly increase** with every change. |
| `cp_keys`, `cp_tls_client_spki` | The full sets of trusted signing keys and client-certificate pins. This is how you rotate keys ([§18.3](#183-key-rotation)). |
| `data_path` | `wireguard` or `direct`. |
| `overlay`, `core_endpoint` | Overlay CIDR and the `host:port` agents dial (DNS names re-resolved every 60 s). |
| `proxy_groups` | Named groups of proxy identities ([§17.2](#172-proxy-groups)). |
| `api_sources` | **Direct mode only:** who may reach the API port. In WireGuard mode the API is reachable only from peers marked `"api": true` (normally the core) and only on the tunnel interface. |
| `feature_flags` | Toggles: `exec`, `allow_setuid`, `nested_containers`, `image_builds`. An operator's local settings can forbid what the CP enables, never the reverse: `allow_setuid`, `nested_containers` and `image_builds` need `true` here **and** locally; `exec` is on when allowed locally unless you set it to `false`. |
| `host_restarts` | Optional. Lets agents restart their host for updates that need it, in a nightly window ([§18.6](#186-planned-host-restarts)). Absent or `"enabled": false`: the need is reported and nothing restarts. |
| `backup_targets` | Same shape as `PUT /agent/backup-targets`; stored on apply. |
| `heartbeat_interval_s`, `webhook_url`, `metrics_url` | Applied on the next interval / delivery. |
| `min_agent_version` | An agent older than this reports `status: degraded` in `GET /agent/health` and heartbeats (reason `agent version … is below the fleet minimum …`); it keeps serving. Upgrade it with `POST /agent/upgrade`. |

**Signature:** Ed25519 over the **canonical JSON** of the bundle exactly as you send it: object keys sorted lexicographically at every level, no insignificant whitespace, UTF-8, arrays in their given order, `null` and empty fields kept as sent, with only the `signature` field removed (`signed_by` stays in). The agent canonicalizes the raw bytes it receives, so sign the same JSON you transmit. Check your signer against `docs/spec/testvectors/fleet_config.json` before your first rollout; canonicalization mismatches are the usual cause of `invalid_config`.

### 17.2 Proxy groups

A group is a named set of proxy identities. Each published port lists one or more groups in `groups` (default `["default"]`); a port is reachable from the union of its groups.

- **WireGuard mode entries:** `{ "name", "wg_public_key", "tunnel_ip", "api"? }`. Each tunnel IP must lie **inside the overlay CIDR the agent was assigned**, and is installed with `AllowedIPs` of exactly that `/32`.
- **Direct mode entries:** `{ "cidr": "203.0.113.10/32" }` or `{ "host": "edge.example.com" }` (hostnames are resolved by the agent every 60 s, keeping last-known addresses for up to 24 hours if resolution fails).
- Changing a group changes access for every referencing port on every agent, immediately, **with no container restarts**.
- **An empty group allows nothing** (fail closed). If a config cannot be applied, the last good ruleset stays in place.

### 17.3 Delivery: push and pull

- **Push:** `PUT /agent/config` (full bundle) or `PUT /agent/network` (proxy groups only) to each agent. Idempotent and declarative: safe to repeat and to run from a fleet job.
- **Pull:** agents fetch `GET {CP}/api/agents/{id}/config` (ETag) every heartbeat interval and at startup, so an agent that was offline, or is brand new, converges without you tracking who missed what. A new agent applies the current config **before it opens any published ports** (default deny until then).
- **Apply rules:** verify the signature against pinned CP keys, require `generation` strictly greater than the applied one, validate against local safety rails, apply atomically, emit `config.applied`, and report `applied_generation` in the next heartbeat. Invalid or unverifiable config is rejected and the last-good state stays.
- **Convergence:** seconds with push; at most one heartbeat interval with pull.

### 17.4 Safety rails you cannot override

Local agent settings protect against a buggy or mis-generated config: peers must be in the assigned overlay; direct mode rejects `0.0.0.0/0`, `::/0` and over-broad prefixes; the CP cannot switch an agent from `wireguard` to `direct`; a generation older than the applied one is refused (so the allowlist cannot be rolled back to a broader state).

### 17.5 What your CP should do

- Treat the fleet as **desired config plus convergence**: bump `generation` on any change, store the last published bundle, show each agent's `applied_generation`, and alert on lag.
- Replace a proxy **make-before-break**: publish a group containing old and new, wait until all agents report the generation (or a timeout), then publish the final list.
- New agents need no manual proxy or peer changes: registration allocates their tunnel IP and writes their peer on the core.
- Roll out agent upgrades in waves ([§18.1](#181-upgrades)).

---

## 18. Operations: upgrades, rotation, decommission

### 18.1 Upgrades

`POST /agent/upgrade` with `{version, url, sha256, signature}`. The agent verifies the release signature with its **embedded release public key**, downloads to a staging path, verifies the checksum, tests the new binary, swaps atomically (keeping the previous one), drains, and lets systemd restart it. If the new version does not report healthy within 60 seconds it rolls back automatically. **Running containers are unaffected** (Podman owns them), so an upgrade never restarts tenant workloads.

Rollout pattern: upgrade a canary, wait for `GET /agent/health` = `ok` and the new `version` in heartbeats, then proceed in waves. Do not upgrade across major versions without checking the release notes. Downgrades are refused unless explicitly forced.

### 18.2 Local configuration vs remote configuration

`/etc/scagent/config.yaml` on the VM holds **local, non-overridable** settings (safety rails, listen ports, limits, overcommit, allowlists, whether persisted secrets, `exec`, `allow_setuid` or `nested_containers` are permitted, `features.host_restarts`, `limits.max_shm_bytes`, the `nested.*` profile settings). Your CP-pushed configuration is stored separately and can only operate inside those bounds.

### 18.3 Key rotation

Rotate CP keys with an **overlap**:

1. Publish a fleet config whose `cp_keys` contains both the new key and the old one (and, for client certificates, both pins in `cp_tls_client_spki`). Wait until every agent reports that generation.
2. Switch your signer and client certificate to the new key.
3. Publish a bundle without the old key.

Rotate an **agent's** identity with `POST /agent/rotate-key`. The response contains the new pins; update your stored `tls_spki` for that agent atomically with the switch (the response arrives over the still-valid channel, so nothing is lost if you record it before reconnecting). If you lose track of an agent's pin, re-read `public_keys.tls_spki` from a previously trusted channel or re-register.

### 18.4 Decommission

`POST /agent/decommission` (with `{"confirm": "<agent_id>"}`) deletes all stacks, wipes secrets, keys and firewall rules, and leaves the VM ready to destroy or re-register. Remove the agent's peer file from the core and forget its keys.

### 18.5 State loss

Agents are replaceable: **your CP holds each deployment's spec, and backups hold the data.** Volume data is not backed up unless backups are configured; cloud disk snapshots of the data volume are a complementary option. If a VM dies, create a new VM (new setup code) and restore deployments from backups.

### 18.6 Planned host restarts

The installer turns on automatic security updates. Some of them (a new kernel, libc) take effect only after a restart. The agent notices, tells you, plans the restart for a quiet hour, and lets you move it, so you can warn the people affected and give them a chance to delay.

**Turn it on** by adding a policy to the fleet config ([§17.1](#171-the-fleet-config-bundle)). Only `enabled` is required; the other values shown are the defaults:

```json
"host_restarts": {
  "enabled": true,
  "window_start": "03:00",
  "window_minutes": 60,
  "timezone": "UTC",
  "notice_hours": 24,
  "max_delay_hours": 168
}
```

| Field | Meaning |
|---|---|
| `window_start`, `window_minutes`, `timezone` | The nightly window, in an IANA time zone. Each agent uses its own fixed minute in it, so a fleet does not restart all at once. |
| `notice_hours` | The least time between noticing the need and the planned restart (0 to 720). |
| `max_delay_hours` | How far past the first planned time you may move the restart, in total (0 to 720). |

Without a policy the agent reports the need and never restarts the host. An operator can forbid planned restarts on a host with local `features.host_restarts: false`; `capabilities.host_restarts` in `GET /agent/info` shows that setting. A policy with an invalid value makes the whole bundle `invalid_config`.

**The object.** `GET /agent/host-restart`, the heartbeat's `host_restart` and the data of the `host.restart_needed`, `host.restart_scheduled` and `host.restarting` events all have this shape:

```json
{
  "state": "scheduled",
  "reasons": ["linux-image-6.8.0-90-generic"],
  "needed_since": "2026-12-22T06:41:00Z",
  "scheduled_at": "2026-12-24T03:17:00Z",
  "latest_at": "2026-12-31T03:17:00Z",
  "scheduled_by": "agent"
}
```

| `state` | Meaning |
|---|---|
| `not_needed` | Nothing to do. The heartbeat leaves `host_restart` out. |
| `needed` | A restart is needed and none is planned, because planned restarts are off. |
| `scheduled` | The host restarts at `scheduled_at`. `scheduled_by` is `agent` or `control_plane`. |
| `restarting` | The host is going down. |

`reasons` lists the packages that asked for the restart and can be empty.

**What your CP does:**

1. When a heartbeat carries `state: "scheduled"`, or on `host.restart_scheduled`, tell the owners of the deployments on that agent: the time, the reason, and that they can delay it until `latest_at`.
2. To move it, call `PUT /agent/host-restart` with `{"scheduled_at": "2026-12-26T03:00:00Z"}`. Any future time up to `latest_at` is accepted, earlier or later than the current one, inside the window or not. The answer is the updated object, the next heartbeat confirms it, and `host.restart_scheduled` is emitted. You can move it as often as you like; `latest_at` does not move.
3. On `host.restarted`, check `not_running`, and tell the owners it is done. Expect missed heartbeats and an unreachable agent for a few minutes in between.

`PUT` errors: `400 invalid_request` for a time in the past or after `latest_at`; `409 conflict` with `details.reason` `not_needed` (no restart is needed), `not_enabled` (planned restarts are off) or `restarting` (too late).

**No answer means yes.** If nobody responds, or your CP cannot be reached, the restart happens at the planned time.

**At the planned time** the agent waits up to 30 minutes for running operations (backups included) and package installs to finish. If they do not, it moves the restart to the next night. Once `latest_at` has passed it stops waiting and restarts anyway. A planned time that was missed by more than an hour, because the agent was not running, moves to the next night. The containers are stopped by the normal shutdown, so they get their stop signal.

**Afterwards** the firewall and the tunnel come up first, then every container that was running, on the same host ports. When the deployments have settled, or after 5 minutes at most, the agent emits `host.restarted`.

From a shell: `scactl host-restart` shows the plan and `scactl host-restart --at 2026-12-26T03:00:00Z` moves it.

---

## 19. Reliability patterns for your control plane

**Treat the agent as declarative and idempotent.** Deployments converge toward the spec you last sent; the agent restarts crashed containers with backoff, brings stacks back after reboot (firewall and tunnel first, then containers, in dependency order, on the same host ports), and removes orphans. You do not need to babysit containers.

1. **Persist intent before you call.** Save the deployment record, then call the agent with an `Idempotency-Key` derived from your record. After a CP crash, retry the same call with the same key.
2. **Store the operation id** returned by every `202`. On restart, poll unfinished operations instead of guessing.
3. **Reconcile periodically** (for example every few minutes, and at CP startup): for each agent, `GET /deployments` and compare with your database: rebuild proxy routes from `ports` (or `GET /hostnames`), and treat unknown deployments as leftovers to investigate rather than delete blindly. Events give you low latency; reconciliation gives you correctness.
4. **Use events and webhooks with `seq` cursors**; deduplicate; fall back to reconciliation if you fall behind.
5. **Handle `409`s deliberately:** `insufficient_capacity` → place elsewhere or ask the user to stop something; `operation_in_progress` → wait for the running operation; `deployment_exists` → fetch and compare; `stale_generation` → your fleet job raced another; re-read the applied generation.
6. **Back off on `429` and `503`,** honoring `Retry-After`, with jitter.
7. **Timeouts:** use client timeouts of ~30 s for ordinary calls and `?wait=true` calls up to 130 s; never assume a timed-out request failed (it may have succeeded: check with the operation or with `GET`).
8. **Never share signing keys between environments,** and give read-only consumers (dashboards, Prometheus bridges) a `read-only` key.
9. **Do not put secrets in `env`, `labels` or compose text;** use `env_secret` and `registry_auth` so they are sealed.
10. **Expect ports to be stable, but verify:** treat `deployment.ports_changed` as a routing-table rebuild trigger.
11. **Plan for the core being the hub:** its outage stops tenant traffic and API access but not running containers; agents keep applying their last-good firewall rules and reconnect on their own when the core returns.

---

## 20. Error reference

`code` values you should be prepared to handle. `details` shows the keys that are present.

| HTTP | `code` | Meaning and typical handling |
|---|---|---|
| 400 | `invalid_body` | Malformed JSON, unknown field, trailing data, empty body where required. `details.field`. |
| 400 | `invalid_request` | A parameter or header is invalid (`details.parameter`). |
| 400 | `invalid_compose` | The compose document could not be parsed or interpolated. `details.line`. |
| 400 | `invalid_idempotency_key` | Key format is wrong. |
| 400 | `id_mismatch` | `deployment_id` in the body differs from the path. |
| 401 | `unauthorized` | `details.reason`: `signature`, `stale`, `replayed`. |
| 403 | `forbidden` | The key's role does not permit this. |
| 404 | `not_found` | Deployment, service, operation, backup or hostname unknown. |
| 409 | `deployment_exists` | Id taken with a different spec. |
| 409 | `insufficient_capacity` | `details.resource`, `required`, `available`, `running_deployments`. |
| 409 | `host_disk_low` | Disk-pressure protection; free space first. |
| 409 | `operation_in_progress` | `details.operation_id`. |
| 409 | `idempotency_key_reused` | The key was used for a different request. |
| 409 | `conflict` | Concurrent identical request in flight (`Retry-After: 1`) or another state conflict. |
| 409 | `port_unavailable` | A specifically requested host port is taken. |
| 409 | `stale_generation` | `details.applied_generation`. |
| 409 | `backup_in_progress` | Only one backup at a time per agent. |
| 413 | `payload_too_large` | Body over 1 MiB. |
| 422 | `policy_violation` | `details.violations[]` ([§12.4](#124-policy-violation-responses)). |
| 422 | `image_pull_failed` | `details.image`. Credentials never appear. |
| 422 | `post_deploy_failed` | Script failed; output in the operation. |
| 422 | `invalid_config` | Fleet config unsigned, badly signed, or violates a safety rail (`details.reason`). |
| 422 | `invalid_sealed_value` | A sealed field could not be opened. Re-seal to the agent's current `enc` key with the right AAD. |
| 422 | `backup_verification_failed` | A part is missing or corrupt, the manifest signature/auth failed, or the key is wrong. |
| 429 | `rate_limited` | Honor `Retry-After`. |
| 500 | `internal` | Unexpected. `details.request_id`: quote it to the operator; the agent logged the cause. |
| 503 | `not_ready` | Starting up or degraded; retry with backoff. |

Operation `error` objects use the same `code` values (plus `timeout` and `rolled_back` details).

---

## 21. Worked examples

### 21.1 End to end: register, verify, deploy, route

```text
CP                                        agent VM                          core (WireGuard sidecar)
 │ create VM record + setup code            │                                        │
 │ provision VM (user-data: installer+code) │                                        │
 │                                          │── POST /api/agents/register ─────────► │ (your CP)
 │ ◄── validate token, allocate 10.77.0.7 ──│                                        │
 │ write peers.d/agt_01HZX.conf ──────────────────────────────────────────────────► │ wg syncconf
 │ ── 200 {agent_id, cp keys, tunnel, fleet_config} ──►                              │
 │                                          │ up wg-sca, dial core:51820 ◄─────────► │ handshake
 │ GET https://10.77.0.7:8443/v1/agent/info ─────────── mTLS + signed ─────────────► │
 │ verify pin + keys, mark agent active     │                                        │
 │ POST /v1/deployments (Idempotency-Key)  ─►│ validate → admit → pull → start        │
 │ ◄── 202 {operation} … poll / wait ───────│                                        │
 │ store ports: web:8080/tcp → 10.77.0.7:20417                                       │
 │ proxy route: blog.customer.com → 10.77.0.7:20417 ─────────────────────────────── ►│ tunnel
```

### 21.2 Signed request with `curl` and a shell helper

`sign.py` prints the four headers (using the Python signer in [§7.2](#72-request-signing)); the client certificate is your CP's, and the agent pin is checked by `--pinnedpubkey`:

```bash
AGENT=https://10.77.0.7:8443
BODY='{"pull":true}'
PIN="sha256//<base64 of the agent's SPKI SHA-256>"   # curl wants the base64 form; tls_spki is hex: convert with `xxd -r -p | base64`

curl --tlsv1.3 --cert cp-client.pem --key cp-client.key \
     --insecure --pinnedpubkey "$PIN" \
     -X POST "$AGENT/v1/deployments/app-7f3a9c/redeploy?service=web" \
     $(python3 sign.py k1 POST "$AGENT/v1/deployments/app-7f3a9c/redeploy?service=web" "$BODY" | sed 's/^/-H /') \
     -H 'Idempotency-Key: redeploy-1234' \
     --data-binary "$BODY"
```

(`--insecure` disables CA validation only; `--pinnedpubkey` enforces the pin. In production use your language's TLS API rather than `curl`, and hash the same bytes you send.)

### 21.3 A Go integration in a few lines

```go
c, err := client.New(client.Options{
    BaseURL:      "https://10.77.0.7:8443",
    ClientCert:   cpClientCert,
    AgentSPKIPin: "sha256:9d1f…",
    SignKey:      cpSignKey,
    KeyID:        "k1",
})
op, err := c.CreateDeployment(ctx, apitypes.DeploymentRequest{ /* … */ },
    client.WithIdempotencyKey("create-"+order.ID), client.WithWait())
if client.IsAPIError(err, "insufficient_capacity") {
    // place on another agent
}
// helpers.SealForAgent(ctx, c, "app-7f3a9c|env_secret", plaintext, rand.Reader) seals secrets;
// helpers.SignFleetConfig signs fleet bundles; pkg/cpkit has setup codes and peer files.
```

### 21.4 Minimal deployment (single container)

<!-- fixture: deployment_create_minimal type=DeploymentRequest -->
```json
{
  "deployment_id": "hello-1",
  "compose": "services:\n  web:\n    image: docker.io/library/nginx:alpine\n    ports: [\"80\"]\n",
  "resources": { "memory_bytes": 268435456, "cpu_millicores": 250, "disk_quota_bytes": 1073741824 },
  "services": { "web": { "ports": [ { "container_port": 80, "protocol": "tcp", "kind": "http", "hostnames": ["hello-1.hosts.example.com"] } ] } }
}
```

### 21.5 TCP service (PostgreSQL) reachable on a public port

Deploy `postgres:16` with a `5432/tcp` port (`kind: "tcp"`). The response reports `host_ip: 10.77.0.7, host_port: 20503`. You allocate public port `32001` on the core, configure the L4 forwarder `32001 → 10.77.0.7:20503`, and give the user `host1.hosts.example.com:32001`. Keep `32001` for the life of the deployment.

---

## 22. Glossary

| Term | Definition |
|---|---|
| **AAD** | "Additional authenticated data" in HPKE: context bound into a ciphertext so it cannot be moved to another field. |
| **Agent overlay** | The non-compose fields of a deployment spec that the agent enforces. |
| **Core deployment** | CP, reverse proxy and WireGuard sidecar deployed together. |
| **Cryptokey routing** | WireGuard's rule that a packet is accepted only if it decrypts under a peer's key and its source is that peer's allowed address. |
| **Generation** | Monotonic version number of fleet config. |
| **HPKE** | Hybrid Public Key Encryption (RFC 9180), used for sealed secrets. |
| **Operation** | A record of a long-running request. |
| **Overlay CIDR** | The private address range used inside the WireGuard network. |
| **Proxy group** | A named set of proxy identities allowed to reach published ports. |
| **Sealed value** | An HPKE-encrypted secret in `{v, enc, ct}` form. |
| **SPKI pin** | SHA-256 of a certificate's `SubjectPublicKeyInfo`, used instead of a CA to identify a peer. |
| **Tunnel IP** | An agent's or proxy's address inside the overlay. |
