# Simple Container Agent — Specification (Draft 0.5)

Status: draft for review. Items marked **[DECISION]** are choices I made that you may want to revisit; open questions are collected in §14.

**Changes in 0.5**:

- The control plane and the reverse proxy are bundled into one **core deployment** (§1.2, §2). The WireGuard sidecar therefore belongs to the core, so the tunnel carries **both** tenant traffic **and** the control plane's agent API calls (§3.5.5).
- The agent API now listens on the **tunnel IP only**, so agent VMs need **no inbound port open to the internet**; either side can initiate the tunnel, and agents dial the core's stable endpoint (§3.2, §3.5.5, §4.3).
- Agent peers on the core are **managed automatically** at registration through a watched `peers.d` directory (§3.5.5, §8.3, §10).
- New **routing and domains reference design** for the core's proxy (wildcard platform subdomains, custom domains, TLS, raw TCP/UDP), plus per-port hostnames metadata and a `GET /hostnames` listing to support reconciliation (§3.5.4, §5.2, §10.1).
- Overlay ranges only need to differ between apps that share a network namespace (§3.5.5).

**Changes in 0.4**:

- Proxies are expected to be **Docker containers on Linux hosts**. §3.5.5 now shows how to give them the WireGuard data path (a sidecar container sharing the proxy's network namespace, with a reference `scagent-wg` image), and how the overlay address range is chosen and validated. The default overlay range moved to `10.77.0.0/16`.
- **Backup keys and secret persistence** defaults chosen (§3.3, §9.4).
- Repo confirmed as `github.com/RestlessDev/simple-container-agent`; install URLs, image names, and Go module path filled in (§7.3, §7.4, §13.1).
- Dockerfile `build:` confirmed out of scope for v1.

**Changes in 0.3** (driven by review feedback):

- The **proxy → agent data path is encrypted and authenticated with WireGuard**, which covers HTTP, raw TCP, and UDP alike and is managed by the agent (§3.5.5). Proxy allowlists become WireGuard peers.
- **Hostname enforcement is dropped**: access control is by proxy only. Hostnames remain optional deployment metadata (§3.5.4). The optional Host/SNI guard is removed from v1.
- **Updating the proxy list** is a first-class, fleet-wide workflow with CLI support (§3.5.3).
- Backup **stops the stack, snapshots, and restarts it** by default (confirmed); `hooks`/`live` remain optional extras (§9.3).
- License: **Apache-2.0** (§7.4).

**Changes in 0.2**:

- Deployments are now **compose stacks** (one or more services); a single container is just a one-service stack (§5.2, §6).
- Agents are **generic**: the control plane (CP) URL is supplied at first boot together with the setup code (§4).
- **Hostnames** are part of a deployment and can change at any time (§3.5.4).
- **Fleet-wide proxy allowlists** with named groups, signed config generations, push + pull sync, and safety rails (§3.5.3, §8).
- Install script and binaries are **hosted on GitHub Releases**, signed, built in GitHub Actions (§7.4).
- **Backup / restore / migration** of deployments via S3-compatible storage (S3, Backblaze B2, MinIO…) (§9).
- Many ports per service, **TCP and UDP**, HTTP or raw (§5.2, §3.5).
- Capacity model built around "**stop what you're not using**" (§6.5).
- Resolved: proxy runs elsewhere, post-deploy is in-container only, inbound API port is fine, Go, local filesystem persistence, tens of containers per host.

---

## 1. Overview

**simple-container-agent** ("the agent") is a small open-source daemon installed on a dedicated Linux VM. It launches and manages Podman containers (as compose-style stacks) on behalf of a remote **control plane** (CP) — the app that owns users, billing, and reverse proxying. One agent binary serves many different CPs; which CP it works for is decided at first boot, not at compile time.

The agent:

- Accepts authenticated, encrypted commands to deploy, update, stop, start, and delete stacks, and to back them up and restore them.
- Enforces per-stack and per-service CPU, memory, disk, and PID limits.
- Reports the host port mapping for every published port (TCP/UDP, HTTP or raw) back to the CP.
- Restricts network access so published ports are reachable only from the CP's reverse proxies, never directly from users, and carries proxy traffic over an encrypted, authenticated WireGuard tunnel (HTTP, TCP, and UDP).
- Exposes logs, events, and host/container resource metrics.
- Registers itself with the CP on first boot using a one-time setup code, and then stays in sync with fleet-wide configuration (proxy allowlists, etc.).
- Installs identically on any cloud (AWS, DigitalOcean, Azure, GCP, Hetzner, …) through one script hosted on GitHub, and can be tested locally in a KVM/libvirt VM.

### 1.1 Non-goals (v1)

- Multi-node scheduling or orchestration (the CP decides which agent gets a workload; migration is CP-driven using agent primitives).
- Being the reverse proxy or terminating tenant TLS (the CP's proxy does that; the proxy runs on other servers).
- Image builds (`build:` in compose is rejected; images must be pullable).
- Replicas/scaling of a service (`deploy.replicas` must be 1).
- Hostname-based (Host header / TLS SNI) enforcement on the VM; access control is by proxy identity only.
- Windows/macOS hosts.

### 1.2 Terminology

| Term | Meaning |
|---|---|
| Control plane (CP) | The remote application that owns and commands agents. Many different apps can each be a CP for their own agents. |
| Agent | This program; one per VM. |
| Deployment | One managed **stack**: a compose project of 1..N services plus agent-level settings. Identified by a CP-supplied ID. |
| Service | One container definition within a deployment (a compose service). |
| Proxy | The reverse proxy that forwards tenant traffic to published ports on agents. Normally bundled with the CP in the core deployment. |
| Core deployment | The app's own deployment: control plane + reverse proxy + WireGuard sidecar, bundled together (one container, or a small compose stack whose services share the sidecar's network namespace). Agents run on separate full VMs and do the heavy lifting. |
| Proxy group | A named list of proxy sources (IPs/CIDRs/hostnames) managed fleet-wide by the CP. |
| Setup code (join code) | One-time string containing the CP URL and bootstrap token, given to the agent on first boot. |

---

## 2. Architecture

```
                 ┌────────────────────────────────┐
  tenant users → │ Core deployment (app-owned)    │
  (HTTP/TCP/UDP) │  control plane + reverse proxy │
                 │  + WireGuard sidecar           │
                 └───────┬────────────────────────┘
                         │ one WireGuard tunnel carries both:
                         │  • tenant traffic  → overlay_ip:host_port
                         │  • agent API calls → overlay_ip:8443 (mTLS)
                         │ agents admit only the core's peer key(s)
                         │ (agent → core public HTTPS: registration,
                         │  heartbeat, config pull; outbound only)
                 ┌───────▼──────────────────┐
                 │  Agent VM                │
                 │  ┌────────────────────┐  │
                 │  │ scagent (Go daemon)│  │
                 │  └──┬────────┬────────┘  │
                 │     │        │ nftables  │
                 │  Podman   firewall mgr   │
                 │  (libpod REST, unix sock)│
                 │  ┌─stack A──┐ ┌─stack B┐ │
                 │  │ web  db  │ │  app   │ │
                 │  └──────────┘ └────────┘ │
                 └──────────────────────────┘
                            │ (backup/restore only)
                            ▼
                  S3 / Backblaze B2 / MinIO
```

### 2.1 Key design decisions

1. **[DECISION] Go**, single static binary for amd64/arm64.
2. **[DECISION] Podman via its REST API** over the rootful unix socket (`podman.socket`), not by shelling out. Structured errors, streaming logs/stats, no shell-injection surface.
3. **[DECISION] Compose is parsed and translated by the agent itself**, not delegated to `podman-compose`/`docker-compose`. We use `compose-spec/compose-go` to parse, interpolate, validate, and normalize the file, then a policy engine checks it, and the agent creates networks, volumes, and containers through the Podman API. Reason: the agent must guarantee limits, ports, firewall rules, hardening, and cleanup for *untrusted* compose files. External compose providers would create containers we'd then have to audit and patch after the fact. Trade-off: only a documented subset of compose is supported (§6.1). Fallback if a required feature is missing: extend the translator.
4. **[DECISION] Rootful Podman; containers unprivileged.** The agent needs nftables, XFS quotas, and cgroups. Tenant containers use user namespaces, dropped capabilities, and no privileged mode.
5. **[DECISION] CP → agent over pinned-key mutual TLS** (agent is the server; in WireGuard mode the API is reachable only over the tunnel, so no public inbound port is needed). No PKI/CA required (§3.2).
6. **[DECISION] SQLite** at `/var/lib/scagent/state.db` for intent and metadata; Podman is the source of truth for runtime; a reconciler repairs drift. The local filesystem is the persistence layer, and backups (§9) provide portability.
7. **[DECISION] Ship a Go client library** (`pkg/client`) implementing request signing, sealed-secret encryption, and typed API calls, plus a `scactl` CLI built on it. Because several different apps will act as CPs, a shared client avoids each app re-implementing the security-critical parts. `scactl` doubles as the local test driver.
8. **[DECISION] Proxy → agent traffic runs through a WireGuard tunnel** managed by the agent (kernel WireGuard configured with `wgctrl-go`). The proxies are on other servers across the public internet, and WireGuard is the one mechanism that encrypts and authenticates HTTP, raw TCP, and UDP uniformly, with no per-app configuration and low overhead (§3.5.5).

---

## 3. Security Model

### 3.1 Threat model

Defended against:

1. Anyone on the internet who finds the agent API port or a published container port.
2. A malicious tenant whose stack tries to escape, reach the agent API, the cloud metadata service, the VPC, or other tenants' stacks.
3. A network attacker replaying or tampering with captured control messages.
4. A cloned VM image trying to impersonate an agent, or a stolen setup code.
5. A compromised or malicious compose file (arbitrary YAML from an end user) trying to gain host access.
6. A leaked backup bucket.
7. An attacker on the public internet who eavesdrops on, or **spoofs**, traffic between the proxies and the agent (source addresses are trivially forged for UDP, and plaintext HTTP/TCP is readable in transit).

Out of scope: a fully compromised CP (it is trusted), and kernel-level container escapes (mitigated, not eliminated).

### 3.2 Transport: pinned-key mutual TLS (no PKI)

- The API listens on `:8443` with **TLS 1.3 only**. In the default WireGuard mode it binds to the agent's **tunnel IP only**, so it is not reachable from the internet at all; in `direct` mode it listens on all addresses and the firewall restricts it to `api_sources`. mTLS and request signatures apply in both modes (the tunnel is an additional layer, not a replacement).
- **Agent identity:** at first start the agent generates an Ed25519 keypair and a self-signed certificate (IP SANs for its addresses). The CP records the **SPKI SHA-256 pin** during registration and verifies it on every connection. No public CA or DNS name is required.
- **CP identity to the agent:** the CP has its own Ed25519 keypair (one per CP, ideally per environment). The agent trusts a *set* of pinned CP public keys, delivered at registration and updated only via signed fleet config (§8). The CP presents a client certificate (self-signed is fine) and the agent's `VerifyPeerCertificate` checks the key against the pinned set. Requests from anyone else fail at the TLS handshake, before any HTTP parsing.
- **Agent → CP (registration, heartbeat, config pull):** normal HTTPS to the CP URL, verified with system roots, with an optional SPKI pin included in the setup code. Subsequent calls are additionally signed by the agent's identity key.
- **Key rotation:** the CP publishes a new key alongside the old one in fleet config (overlap), then removes the old. The agent rotates its own key via `POST /agent/rotate-key`, which returns the new pin over the still-valid channel.

### 3.3 Message-level protection

- **Request signing:** every request carries `X-SCA-Timestamp`, `X-SCA-Nonce`, and `X-SCA-Signature` (Ed25519 over `method + path + query + timestamp + nonce + sha256(body)`) by a pinned CP key. The agent rejects timestamps more than 60 s off and repeated nonces. Defense in depth on top of TLS, and gives a per-request audit trail tied to a CP key ID.
- **Sealed secrets:** secret fields (registry credentials, secret env vars, secret compose `secrets`, backup credentials, backup encryption keys) are encrypted client-side with **HPKE (RFC 9180; X25519 / HKDF-SHA256 / ChaCha20-Poly1305)** to the agent's long-term encryption public key (published at registration). Intermediaries and CP logs never see plaintext.
- Secrets are never logged and are redacted from API responses. Registry credentials are used for pulls and held only in memory unless needed for later `redeploy` (stored encrypted at rest, see below). Service secrets are provided to containers through Podman secrets (`type=env` / mounted file), keeping them out of `podman inspect`.
- **Secrets at rest:** persisted encrypted (XChaCha20-Poly1305) under a data key stored in `/var/lib/scagent/keys` (0600). This lets `redeploy`, `recreate`, and scheduled backups work after reboot without the CP re-sending secrets. It protects against casual disclosure (backups of the state DB, disk snapshots without the key dir) but not against root on the VM. **[DECISION]** persist by default; `features.persist_secrets: false` makes the agent hold them only until reboot (a per-agent local setting; the CP cannot override it). Persisting is the default so redeploy, recreate, and scheduled backups work unattended.

### 3.4 Authorization

- v1: a single CP identity per agent, with optional roles carried in the CP key entry (`admin`, `read-only`) so a monitoring-only credential can call only `GET` endpoints.
- Deployment IDs match `^[a-z0-9][a-z0-9-]{0,62}$`. Service/volume/network names are validated by compose-go plus a stricter agent regex.
- No request field is ever interpolated into a shell command. All Podman/nft/xfs operations use structured APIs or argv arrays.

### 3.5 Network isolation & firewall

#### 3.5.1 Goals

Published ports are reachable **only from the app's proxies**, for **TCP and UDP**, even though Podman itself would happily publish them to the world. Because proxy traffic crosses the public internet, it must also be **encrypted and source-authenticated**: an IP allowlist alone provides neither (and UDP source addresses can be forged). The agent API is reachable only from the core deployment, over the tunnel, and is not exposed to the internet in WireGuard mode. Containers cannot reach the host, the cloud metadata service, the VPC, or each other across stacks.

#### 3.5.2 Host firewall (nftables, agent-owned)

- Default-deny inbound on all interfaces. Allowed: the WireGuard UDP port (optional; §3.5.5), the API port from CP peers **on `wg-sca` only** (in `direct` mode: from `api_sources` on the public interface), SSH from configured admin CIDRs (or closed entirely), ICMP as needed, established/related traffic, and the published-port rules below.
- The agent owns a dedicated `inet scagent` table, applied atomically (`nft -f`), so an update never leaves a gap. Other firewall managers (`ufw`, `firewalld`) are disabled by the installer.
- **Published-port rules.** Each published port (service, container port, protocol) gets a host port from the reserved range (default `20000–39999`). Podman's netavark DNATs in `prerouting`, so agent rules match the **pre-DNAT** destination (`ct original proto-dst`) in a chain hooked ahead of netavark's, and the container-side forward path is filtered by the same sets. Concretely, in the default WireGuard mode each port maps to `iifname "wg-sca" tcp dport <p> ip saddr @proxy_group_<g> accept` (or `udp dport …`), so the ports are not reachable from any other interface at all; in `direct` mode the `iifname` match is dropped. A final default drop covers the whole reserved range. Rules are **generated from the state DB** for every port of every deployment, including *stopped* ones (harmless, and keeps things stable).
- **Test priority:** published-port bypass of naive `INPUT` rules is the classic container firewall failure; §12 makes it a first-class test on every supported distro, for IPv4 and IPv6, for TCP and UDP, and across reboot and container restart.
- **Proxy sources** are nft sets per **proxy group** (below). In WireGuard mode the elements are the proxies' tunnel IPs, which are cryptographically bound to each peer's key and so cannot be forged. In `direct` mode (private networks, local dev) the elements are IPs/CIDRs, and hostname entries are resolved by the agent (default every 60 s, TTL-aware); on resolution failure the last-known addresses are kept for up to 24 h.
- **Egress controls for containers (default):** block the host's own addresses (agent API, SSH, Podman socket), the cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, other link-local), RFC1918/ULA ranges so tenants can't scan the VPC, and the WireGuard overlay range so tenants can't reach the proxies. Internet egress allowed by default; a stack can set `network.egress: "none"`. Egress rules are keyed on each stack's network subnets.
- **Stack isolation:** every deployment gets its own Podman network(s), with inter-network forwarding dropped, so stacks cannot reach each other. Services within a stack reach each other by service name (netavark + aardvark-dns).
- **IPv6:** **[DECISION]** disabled on container networks in v1; the host ruleset covers both families so no unfiltered path exists.

#### 3.5.3 Proxy groups and updating the proxy list (fleet-managed)

Access control is **by proxy only**: a published port accepts connections from the app's proxies and from nothing else. Proxies belong to the app (CP) and change over time as the app scales its edge, so the allowlist is a set of **named groups managed by the CP for the whole fleet**, not something configured per deployment or per host:

```json
{
  "generation": 42,
  "groups": {
    "default": [
      { "name": "core-1", "wg_public_key": "Zm9v…=", "tunnel_ip": "10.77.1.5" },
      { "name": "core-2", "wg_public_key": "YmFy…=", "tunnel_ip": "10.77.1.6" }
    ],
    "eu-edge": [ { "name": "edge-eu-1", "wg_public_key": "…", "tunnel_ip": "10.77.2.5" } ]
  }
}
```

(In `direct` mode, entries are `{"cidr": "203.0.113.10/32"}` or `{"host": "edge.example.com"}` instead of WireGuard peers.)

- Each published port references one or more groups (default `["default"]`). Changing a group changes access for every referencing port on every agent, immediately, with no container restarts.
- **One change, whole fleet.** The CP edits its proxy list once. The change reaches agents by **push** (`PUT /agent/network` on each agent, near-instant) and by **pull** (agents fetch signed fleet config every heartbeat interval, default 30 s, and at startup), so an agent that was offline, or is brand new, converges without the CP tracking who missed what (§8).
- **Generations:** config carries a monotonically increasing `generation`, signed by the CP key. The agent ignores anything not newer than what it has applied, so the allowlist can't be rolled back to an older (broader) state. Every heartbeat reports the applied generation, so the CP can see exactly which agents lag.
- **Make-before-break:** to replace a proxy without dropping traffic, the CP publishes a group containing old+new, waits until all agents report the generation (or a timeout), then publishes the final list.
- **Local safety rails** (agent config, not overridable by the CP): in WireGuard mode every peer's tunnel IP must lie inside the overlay CIDR the agent was assigned, and is installed with `AllowedIPs` of exactly that /32. In `direct` mode, `0.0.0.0/0`, `::/0`, and any prefix broader than a configurable minimum (default `/16` v4, `/48` v6) are rejected unless `firewall.allow_broad_cidrs: true` is set locally on that VM. The CP also cannot switch an agent from `wireguard` to `direct` unless `wireguard.allow_direct: true` is set locally. A buggy or mis-generated config therefore can't accidentally open all ports or silently drop encryption.
- An empty group allows nothing (fail closed). If a config can't be applied, the last-good ruleset stays in place.

**Everyday operations** (reference `scactl`, built on `pkg/client`):

```
scactl proxies add     --group default --name core-3 --wg-key <pubkey> --tunnel-ip 10.77.1.7
scactl proxies remove  --group default --name core-1
scactl proxies replace --group default --file proxies.yaml     # declarative: whole list
scactl proxies status                                          # per-agent applied generation / lag
```

Expected convergence: seconds with push, at most one heartbeat interval with pull. A removed proxy loses access on each agent as soon as that agent applies the new generation.

#### 3.5.4 Hostnames (deployment metadata only)

Each deployment may declare the public hostnames its ports serve (e.g. `blog-7f3a.hosts.example.com` or a customer's own `blog.customer.com`), either per port or for the deployment as a whole (the deployment-level list is the default for `http` ports that don't list their own). They are set at deploy time and can be changed at any time via `PATCH /deployments/{id}` or `PUT /deployments/{id}/hostnames`, with no restart and no effect on the firewall.

**The agent does not enforce hostnames.** Access control is by proxy identity only (§3.5.3, §3.5.5): a request that arrives through an allowed proxy's tunnel is delivered to the port. The agent stores and reports the hostnames (`GET /deployments`, `GET /hostnames` for the full hostname → deployment/port table, and `GET /hostnames/{name}` for one, exact or wildcard match) so the CP and operators can see what runs where and reconcile the proxy's routing table against the agent's inventory. Routing itself belongs to the core's proxy (§10.1). The field is optional and can be ignored entirely.

Host/SNI enforcement on the VM (a small guard that peeks at the HTTP `Host` header or TLS SNI) was considered and deferred: it adds a hop and complexity, only checks the first request on a connection, and the peer allowlist already gives strong access control.

#### 3.5.5 Encrypted data path (WireGuard)

**Problem.** The core deployment (control plane and proxy) reaches agents over the public internet. Plaintext HTTP/TCP/UDP is readable in transit, and IP allowlisting is spoofable (trivially so for UDP). We need one mechanism that secures HTTP, raw TCP, and UDP with no per-application setup.

**Design.**

- The agent manages a kernel **WireGuard** interface `wg-sca` (via `wgctrl-go`/netlink; no `wg-quick`). Hub-and-spoke: the **core deployment** is the hub, with a stable public UDP endpoint (default `51820`). Each agent is a peer of the core with `AllowedIPs` = the agent's tunnel /32, and the core is a peer of each agent with `AllowedIPs` = the core's tunnel /32.
- **Either side can initiate.** The agent is given the core's public endpoint in fleet config (`core_endpoint`; default: the host of the CP URL on port `51820`) and sends `PersistentKeepalive` to it; the core also knows each agent's endpoint from registration. WireGuard learns endpoints from authenticated packets, so an agent's public IP can change, or sit behind NAT, and the tunnel self-heals as long as the core's endpoint is stable. If the core endpoint is a DNS name, the agent re-resolves it periodically (default 60 s), since WireGuard itself resolves names only when configured. **Agent VMs therefore need no inbound port at all**: the API listens on the tunnel IP (§3.2) and everything else is outbound.
- **Addressing:** the CP allocates tunnel IPs from an app-wide overlay CIDR (default `10.77.0.0/16`, configurable per app; see "Overlay addressing" below), one per agent and per proxy. The agent receives its tunnel IP and the overlay CIDR at registration. Published ports are reported with `host_ip` = the agent's **tunnel IP**, and the proxy connects to `tunnel_ip:host_port` through the tunnel. The nft rules make those ports unreachable from every other interface (§3.5.2).
- **Keys:** the agent generates its WireGuard keypair at first start (private key never leaves the VM) and sends the public key at registration; proxies' public keys arrive in proxy groups. An optional per-peer preshared key (`psk`, sealed) adds a symmetric layer as defense in depth.
- **Security properties:** confidentiality and integrity for all traffic; **source authentication** via cryptokey routing (a packet is accepted only if it decrypts under the peer's key and its inner source is that peer's tunnel IP), so spoofing a proxy is not possible, even for UDP; unauthenticated packets to the WireGuard port get no reply, so the port doesn't answer scans. On agents, UDP `51820` is open in the base firewall by default so the core can initiate, but it can be closed entirely (`wireguard.listen_public: false`), because agents dial out to the core; it can also be restricted to the core's addresses with `wireguard.listen_sources`.
- **Modes:** `data_path: wireguard` (default for production) or `direct` (same VPC/private network, local dev), where the CIDR allowlist applies with the spoofing caveat above. Downgrade rules are in §3.5.3.

**Core side (control plane + proxy in one Docker deployment).** The kernel WireGuard module lives on the Docker host; a container needs only the `NET_ADMIN` capability to create and configure an interface inside its own network namespace (no `--privileged`, no `/dev/net/tun`). The core uses a **WireGuard sidecar** that owns the network namespace, with the control plane/proxy container(s) joined to it, so the control plane's agent API calls and the proxy's tenant traffic both ride the tunnel:

```yaml
services:
  wg:
    image: ghcr.io/restlessdev/scagent-wg:v0.1.0      # reference image built from this repo (proxy-wg/)
    cap_add: [NET_ADMIN]
    volumes:
      - wgkeys:/var/lib/scagent-wg                     # keypair; the private key never leaves this volume
      - wgpeers:/etc/scagent-wg/peers.d                # peer files, hot-reloaded by the sidecar
    ports:
      - "80:80"
      - "443:443"
      - "51820:51820/udp"                              # the WireGuard endpoint agents dial
    restart: unless-stopped
  core:
    image: registry.example.com/myapp/core:latest      # control plane + reverse proxy (one container, or two services sharing wg's namespace)
    network_mode: "service:wg"
    volumes:
      - wgkeys:/var/lib/scagent-wg:ro                  # to read public.key for fleet config
      - wgpeers:/etc/scagent-wg/peers.d                # the control plane writes agent peers here
    depends_on: [wg]
volumes:
  wgkeys: {}
  wgpeers: {}
```

- **Shared namespace, no NAT.** `core` sees the `wg0` interface and the routes to each agent's tunnel IP, so it calls `https://<agent_tunnel_ip>:8443` and proxies to `<agent_tunnel_ip>:<host_port>` with its own tunnel IP as the source address; cryptokey routing works without NAT. Published `ports:` belong on the sidecar because it owns the namespace.
- **Agent peers are managed automatically.** The sidecar watches `peers.d/*.conf` and hot-applies changes (`wg syncconf`). `pkg/cpkit` writes a peer file when an agent registers (public key, tunnel IP, endpoint, keepalive) and removes it on decommission, so adding a VM needs no manual proxy or peer edits (§4.3). `scactl wg proxy-config` produces equivalent files for any extra or external proxy hosts.
- **Core key:** the sidecar generates the core's keypair on first start and writes `public.key`; the control plane publishes it as the core peer (with `"api": true`) in registration responses and fleet config.
- **Scaling and HA:** one core node is the simple case. Additional core/proxy nodes each get their own tunnel IP and key and join the same proxy group, and agents then admit all of them. Until you run more than one, the core is a single point of failure for tenant traffic, which is an app-level concern.
- **Alternatives:** `network_mode: host` for the core (or WireGuard configured on the host via `wg-quick@`/systemd-networkd); or ordinary bridge networking with host-level WireGuard, which needs forwarding plus masquerading to the host's tunnel IP and is not recommended.
- **Requirements:** Linux kernel 5.6+ on the Docker host (or the WireGuard module installed), and UDP `51820` published on a **stable public address** (an IP or DNS name; agents dial it). The sidecar checks kernel support and overlay conflicts at start and logs clear errors.

**Overlay addressing (what you actually need to plan).** Tunnel IPs are only meaningful inside the tunnel, so the overlay range only has to be **unique among the networks the core's namespace or an agent VM can already route to**. Planning is light:

- Pick one overlay range per app in the CP config (default `10.77.0.0/16`) and allocate a tunnel IP per agent and per core/proxy node from it. Different apps' agents are separate fleets, and with the sidecar pattern each core has its own network namespace, so two apps' cores on the same Docker host can both use the default. Ranges only need to differ if namespaces are shared (host networking or host-level WireGuard), e.g. `10.77.0.0/16` for app A and `10.78.0.0/16` for app B.
- Avoid ranges you already use: your VPC/VPN/office subnets and any custom Docker `default-address-pools`. The defaults here are clear of Docker's usual pools (`172.17.0.0/16`–`172.31.0.0/16`, `192.168.0.0/16`) and of Podman's (`10.88.0.0/16`; the agent additionally confines its own container networks to `10.89.0.0/16`). The one well-known reserved block to keep away from is `10.128.0.0/9`, which Google Cloud auto-mode VPC networks use for per-region subnets, which is why the default is `10.77.0.0/16` rather than something in the `10.128–10.255` half.
- The agent enforces this rather than trusting you: it refuses to bring up `wg-sca` if the overlay overlaps any local route or interface (VPC subnet, Docker/Podman network) and reports `overlay_conflict` at registration instead of silently misrouting; the sidecar makes the same check on the core's host.

**Overhead.**

- Per packet: 16-byte WireGuard data header + 16-byte auth tag + outer UDP/IP headers = **60 bytes over IPv4 (80 over IPv6)**. Default tunnel MTU 1420; the agent derives it from the NIC MTU minus 80 (e.g. **1380 on clouds with a 1460 MTU such as GCP**) and clamps TCP MSS on `wg-sca`. Large UDP datagrams may fragment or need application-level sizing.
- CPU and latency: encryption is ChaCha20-Poly1305 in the kernel with no userspace copy, and there is no cost when idle beyond periodic rekeys (about every 2 minutes under traffic). It is generally a small CPU cost and adds well under a millisecond, and throughput is usually limited by the VM's NIC or the internet path before WireGuard. I haven't benchmarked it on your VM sizes, so the dev rig includes an `iperf3` and latency comparison (direct vs tunnel) for small VMs (§12) and the number will be measured, not assumed.
- Limitations: needs a kernel with WireGuard (Ubuntu 24.04 has it; the installer verifies or installs the module); an ISP/provider that blocks the UDP port is rare and the port is configurable; WireGuard's own ACL is just `AllowedIPs`, so nft rules sit on top; a core or proxy that can't run WireGuard (e.g. a managed load-balancer service) can't use the tunnel and must use `direct` mode with app-level TLS; a Docker-hosted core doesn't have this limitation (see above).

**Alternatives considered.**

| Option | Why not the default |
|---|---|
| App-level TLS/mTLS between proxy and container | TCP only; needs configuration in every hosted app; DTLS for UDP is rarely supported. |
| TLS wrappers (stunnel, socat) per port | TCP only; an extra process and cert per port. |
| IPsec (strongSwan) | Covers all traffic but heavier to configure and operate (IKE daemons, policies). |
| Tailscale / Headscale / Nebula | Capable overlays, but add another control plane and daemon dependency; could be a later transport behind the same `data_path` switch. |
| IP allowlist alone | No encryption; source addresses are forgeable, especially UDP. |

The agent API (CP → agent) and registration/heartbeat (agent → CP) are unaffected: they use pinned-key mTLS/HTTPS (§3.2), not the overlay.

### 3.6 Container hardening defaults (enforced by the policy engine)

Applied to every service; compose files cannot weaken them:

- `userns=auto`, `cap_drop: ALL` (plus an agent-config allowlist of capabilities a stack may add back, default empty), `no-new-privileges`, default seccomp, LSM (SELinux/AppArmor) enabled, PID limit (default 512), ulimits, memory limit **mandatory** (§6.4), optional read-only root FS.
- **Opt-in relaxations (v0.2, API guide §12.5).** The control plane may request, per service in the deployment overlay (never in compose), `allow_setuid` (no-new-privileges off, for `sudo` in workspaces) or the `nested` profile (rootless Podman inside the container: `SYS_ADMIN` inside the user namespace, `/dev/fuse`, `/dev/net/tun`, `label=disable`, unmasked `/proc/*`, a five-block user-namespace range so the container has subordinate ids). Each needs the operator's local `features.*` setting (the ceiling, default off) and the fleet config's `feature_flags`. The user namespace stays the boundary.
- Rejected: `privileged`, `pid/ipc/uts/network_mode: host` (or `container:`/`service:` referencing outside the stack), `devices`, host bind mounts, `cgroup_parent`, `userns_mode`, `sysctls` outside an allowlist, `security_opt` that disables confinement, `external` networks/volumes, `runtime` (reserved for gVisor/Kata later).
- Image policy: optional registry/image allowlist and denylist; images pulled by tag, resolved digest recorded and reported.
- Input limits: compose document ≤ 256 KiB, ≤ 32 services, ≤ 128 published ports per deployment, YAML anchor/alias expansion capped (to stop "billion laughs"), interpolation restricted to `env`/`env_secret` supplied by the CP (the agent's own environment is never visible to interpolation).

### 3.7 Host hardening

- systemd unit hardening: `ProtectHome`, `PrivateTmp`, `ProtectKernelModules`, `CapabilityBoundingSet` limited to the capabilities needed (`CAP_NET_ADMIN`, `CAP_SYS_ADMIN`, `CAP_SYS_RESOURCE`, `CAP_DAC_OVERRIDE`, `CAP_CHOWN`, `CAP_FOWNER`, `CAP_SETUID`, `CAP_SETGID`, `CAP_SYSLOG` to see OOM kills in the kernel log).
- Unattended security upgrades; SSH key-only; API only on the configured listener.
- Per-source rate limiting, request size caps (1 MiB; compose documents inside), per-request timeouts.
- Audit log of every state-changing request (ID, time, CP key ID, deployment, result) in journald and an append-only local file.

### 3.8 Backup security

- Backups are **client-side encrypted by the agent** before leaving the VM (AES-256-GCM chunked streaming, or `age`), with a per-backup data key that is wrapped (HPKE) to keys supplied by the CP. A leaked bucket or a compromised object-store credential yields only ciphertext. Object-store credentials are sealed secrets and stored encrypted at rest. See §9.

---

## 4. Registration & Identity

### 4.1 Goals

- One generic agent build serves any CP. The **CP URL is not compiled in**; it arrives at first boot with the setup code.
- A freshly provisioned VM, given only a small blob of user-data, ends up registered with exactly the right CP, with no long-lived secrets baked into images.
- Registration is single-use, expiring, and non-replayable, and cloned images can't impersonate a registered agent.

### 4.2 The setup code

A single copy-pasteable string the CP shows when it creates a new VM record:

```
sca1.eyJ1IjoiaHR0cHM6Ly9jcC5leGFtcGxlLmNvbSIsInQiOiJhYmMxMjMuLi4iLCJwIjoic2hhMjU2Oi4uLiIsImwiOnsicG9vbCI6ImRlZmF1bHQifX0
```

= `sca1.` + base64url(JSON), where the JSON is:

| Field | Meaning |
|---|---|
| `u` | CP base URL (https). |
| `t` | One-time bootstrap token (256-bit random, single use, expires in 1 h by default). |
| `p` | Optional SPKI SHA-256 pin for the CP's TLS certificate (for CPs not using a public CA). |
| `l` | Optional labels the CP wants attached to the agent (pool, region, tier). |
| `v` | Optional minimum agent version. |

The installer/agent also accept the pieces separately (`--cp-url`, `--token`, `--cp-pin`) for people who prefer explicit flags. Because the code contains a token, it's treated as a secret: delivered via user-data, written to `/etc/scagent/setup-code` (0600), and deleted after registration.

### 4.3 Flow

1. **CP creates a VM record** and a setup code bound to (org/pool ID, optional expected public IP, optional cloud instance ID).
2. The CP provisions the VM through the cloud API with cloud-init **user-data** containing the installer command and the setup code (§7.3).
3. On first boot, the installer (§7) installs dependencies and the agent, and writes the setup code to `/etc/scagent/setup-code`.
4. On first start, the agent:
   1. Decodes the setup code, and generates its **Ed25519 identity keypair**, an **X25519 encryption keypair**, a **WireGuard keypair**, and a self-signed API certificate.
   2. Collects facts: hostname, public/private IPs (from interfaces and cloud metadata), CPU/RAM/disk sizes, kernel, Podman version, agent version, detected provider/region/instance ID (informational), machine-id.
   3. Calls `POST {u}/api/agents/register` (path is part of the CP contract, §10) over TLS verified with system roots and the optional pin `p`, sending the token, public keys (including the WireGuard key), cert pin, labels, facts, and its public endpoint.
5. The CP validates the token (unused, unexpired, IP/instance constraints), records the agent, allocates its **tunnel IP**, and, in WireGuard mode, writes the agent as a peer on the core's WireGuard interface (§3.5.5). It returns: `agent_id`, the CP's **public key set** to pin, initial **fleet config** (the core/proxy peers with their WireGuard keys and tunnel IPs, the core's public endpoint, data-path mode, heartbeat interval, feature flags, backup targets), the agent's **tunnel IP and overlay CIDR**, and metrics-push settings if used.
6. The agent deletes the setup code, persists identity in `/var/lib/scagent/identity/`, applies the firewall, brings up `wg-sca` with the core peer(s) (dialling the core's endpoint with keepalive), starts the mTLS API listener **on its tunnel IP**, and becomes `ready`. In WireGuard mode the agent opens no inbound port to the internet.
7. The CP verifies reachability with `GET https://<tunnel_ip>:8443/v1/agent/info` over the tunnel and mTLS, checks the reported cert pin, and marks the agent `active`.

Registration, heartbeat, and config pull go from the agent to the core's **public HTTPS URL** (the `u` in the setup code). That is the only traffic that leaves the tunnel, and it is outbound-only from the agent.

### 4.4 Ongoing

- **Heartbeat:** `POST {CP}/api/agents/{id}/heartbeat` every 30 s with agent version, uptime, applied config generation, container counts, capacity summary, clock skew. CP outages never affect running containers. The CP can also poll `GET /v1/agent/health`.
- **Fleet config pull:** see §8.
- **Re-registration:** losing identity requires a new setup code. Reassigning a VM to a different CP: `POST /agent/decommission`, then start over with a new code (the agent is generic, so no rebuild needed).
- **Decommission:** stops and deletes all stacks, wipes secrets/keys/firewall rules, and leaves the VM ready to destroy or re-register.

### 4.5 Clone/imaging safety

The agent records the cloud instance ID and machine-id at registration and refuses to start if they change, logging a clear error requiring re-bootstrap. Identity keys are generated at first start, never at image build time.

---

## 5. API

Base URL: `https://<agent_tunnel_ip>:8443/v1` (the agent's own address in `direct` mode). JSON over HTTPS with pinned-key mTLS and request signatures. **[DECISION]** REST+JSON with an OpenAPI 3.1 document at `docs/api/openapi.yaml` as source of truth (generated client in `pkg/client`).

Conventions:

- Mutating requests accept an `Idempotency-Key` header (stored 24 h) so retries after network failures are safe.
- Long-running operations (pulls, deploys, backups, restores) return `202 Accepted` with an `operation` object at `GET /v1/operations/{id}` (states, progress, per-step results, output). `?wait=true` (max 120 s) makes the call synchronous.
- Errors: `{ "error": { "code": "insufficient_capacity", "message": "...", "details": {} } }`.
- RFC 3339 UTC timestamps; sizes in bytes; CPU in millicores.

### 5.1 Agent

| Method | Path | Description |
|---|---|---|
| GET | `/agent/info` | ID, version, capabilities (quota backend, cgroup v2, WireGuard, backup), public keys, cert pin, labels, host facts, applied config generation. |
| GET | `/agent/health` | Liveness/readiness: Podman, firewall applied, quota backend, clock skew, CP reachability. |
| GET | `/agent/capacity` | Total, reserved, and committed memory/CPU/disk/ports, split by running vs stopped deployments; what's free to start a new one (§6.5). |
| PUT | `/agent/network` | Push proxy groups + generation (§3.5.3). |
| GET | `/agent/wireguard` | Tunnel status: interface, tunnel IP, peers, last handshake, bytes rx/tx. |
| PUT | `/agent/config` | Push a signed fleet-config bundle (superset of network; §8). |
| PUT | `/agent/backup-targets` | Define named S3-compatible targets (sealed credentials). |
| POST | `/agent/rotate-key` | Rotate the agent identity/API key. |
| POST | `/agent/upgrade` | Self-update (§11). |
| POST | `/agent/decommission` | Wipe everything (§4.4). |
| GET | `/agent/logs` | The agent's own logs. |

### 5.2 Deployments (compose stacks)

**`POST /deployments`** — create and start a stack.

```json
{
  "deployment_id": "app-7f3a9c",

  "compose": "services:\n  web:\n    image: ghcr.io/acme/web:1.4\n    ports:\n      - \"8080\"\n      - \"9000/udp\"\n    environment:\n      DATABASE_URL: postgres://app:${DB_PASSWORD}@db/app\n    depends_on:\n      db: { condition: service_healthy }\n  db:\n    image: postgres:16\n    volumes:\n      - pgdata:/var/lib/postgresql/data\n    healthcheck:\n      test: [\"CMD-SHELL\", \"pg_isready -U app\"]\nvolumes:\n  pgdata: {}\n",

  "env": { "APP_ENV": "production" },
  "env_secret": { "sealed": "<HPKE ciphertext of {\"DB_PASSWORD\":\"...\"}>" },

  "registry_auth": [
    { "server": "ghcr.io", "sealed": "<HPKE ciphertext of {\"username\":\"...\",\"password\":\"...\"}>" }
  ],

  "resources": {
    "memory_bytes": 2147483648,
    "cpu_millicores": 1500,
    "disk_quota_bytes": 10737418240
  },

  "services": {
    "web": {
      "resources": { "memory_bytes": 1073741824, "cpu_millicores": 1000, "layer_quota_bytes": 1073741824 },
      "ports": [
        { "container_port": 8080, "protocol": "tcp", "kind": "http", "hostnames": ["blog-7f3a.hosts.example.com", "blog.customer.com"], "groups": ["default"] },
        { "container_port": 9000, "protocol": "udp", "kind": "udp",  "groups": ["default"] }
      ]
    },
    "db": {
      "resources": { "memory_bytes": 1073741824, "cpu_millicores": 500 }
    }
  },

  "volumes": {
    "pgdata": { "quota_bytes": 8589934592 }
  },

  "hostnames": ["blog.customer.com", "www.customer.com"],

  "network": { "egress": "internet" },

  "post_deploy": [
    { "service": "web", "script": "#!/bin/sh\nset -e\n./migrate.sh\n", "timeout_s": 120, "on_failure": "fail_deployment" }
  ],

  "backup": { "target": "b2-main", "schedule": "0 3 * * *", "retain": 7, "consistency": "stop" },

  "labels": { "tenant": "acme" }
}
```

How the pieces fit:

- **`compose`** is a standard compose document (portable — it can also run under `podman compose` on a laptop). It carries images, commands, environment, healthchecks, dependencies, named volumes, and `ports:`. Interpolation `${VAR}` resolves from `env` and `env_secret` only.
- **Agent overlay** (`resources`, `services.*`, `volumes`, `hostnames`, `network`, `post_deploy`, `backup`) carries what the agent enforces beyond compose semantics. Keeping these outside the compose file means the CP can adjust them without editing the tenant's YAML, and tenants can't override them from inside it. Where both exist, the overlay wins, and compose values (`deploy.resources.limits`, `mem_limit`, `cpus`) are honored only as requests, clamped to the overlay.
- **Only `ports:` entries are published.** `expose:` and unlisted container ports stay internal to the stack network. Host-port numbers in the compose file are ignored (the agent allocates them); `8000-8010` style ranges are expanded (subject to the per-deployment port cap).
- **`kind`** is `http` (default for TCP), `tcp`, or `udp`; it's informational for the CP's proxy. TCP and UDP on the same container port are separate mappings.
- **`hostnames`** (per port, optional) are informational routing metadata: the public names the CP's proxy maps to this port. The deployment-level `hostnames` list is the default for `http` ports that don't list their own (§3.5.4).
- **`host_ip`** in the response is the agent's WireGuard tunnel IP in the default `wireguard` data path (the proxy connects to `host_ip:host_port` through the tunnel), or the VM's own address in `direct` mode.

Response (`201`, or `202` with an operation):

```json
{
  "deployment_id": "app-7f3a9c",
  "state": "running",
  "services": {
    "web": { "state": "running", "container_id": "9c1a…", "image_digest": "sha256:…", "restart_count": 0 },
    "db":  { "state": "running", "container_id": "b7e4…", "image_digest": "sha256:…", "restart_count": 0 }
  },
  "ports": [
    { "service": "web", "container_port": 8080, "protocol": "tcp", "kind": "http", "host_ip": "10.77.0.7", "host_port": 20417 },
    { "service": "web", "container_port": 9000, "protocol": "udp", "kind": "udp",  "host_ip": "10.77.0.7", "host_port": 20418 }
  ],
  "hostnames": ["blog.customer.com", "www.customer.com"],
  "post_deploy": [ { "service": "web", "status": "succeeded", "exit_code": 0 } ],
  "created_at": "2026-09-20T15:04:05Z"
}
```

Behavior:

- **Validate first, side effects later.** Parse → interpolate → policy check → capacity check → *then* pull, create, and start. Failures return precise errors naming the service and key (`unsupported_key: services.web.privileged`) and leave nothing behind.
- **Dry run:** `POST /deployments?dry_run=true` (or `POST /compose/validate`) returns the normalized model, policy violations, computed resource budget, and would-be port count, with no side effects — useful for CP-side UX ("your compose file uses unsupported feature X").
- **Start order** follows `depends_on` (honoring `service_started` and `service_healthy`), with a per-service start timeout.
- **Ports are stable** for the life of the deployment (recorded in the DB and reserved even while stopped), so proxy routing survives stop/start, redeploy, and reboot.
- **Post-deploy scripts run only inside containers** (Podman exec, `sh -c`) in the named service after it is running and, if it defines a healthcheck, healthy. Output is capped (64 KiB) and returned in the operation. `on_failure`: `fail_deployment` (stack stopped, state `failed`) or `ignore`. Scripts execute in listed order. There is no host-side scripting.

**Reading:**

- `GET /deployments` (filter `state`, `label`, `hostname`) — summaries.
- `GET /deployments/{id}` — full status: services, limits, ports, hostnames, restart counts, exit codes, OOM flags, image digests, disk usage vs quota, backup status.
- `GET /hostnames` — the whole hostname → deployment/service/port table (for reconciling the proxy's routing table); `GET /hostnames/{name}` — which deployment/ports serve one hostname (exact or wildcard match).

**Changing a deployment:**

- `PUT /deployments/{id}` — replace the desired spec (same body as create). The agent diffs the normalized model **per service** (compose-style config hash) and only recreates services whose config changed, in dependency order; volumes are preserved; ports stay stable for unchanged `(service, port, protocol)` keys and new ones are allocated. Removed services are deleted; removed volumes are kept unless `prune_volumes=true`.
- `PATCH /deployments/{id}` — narrow live changes with no recreate where possible: `resources` (live cgroup update), `services.*.ports[].groups`, `hostnames` (updates the hostname index), `labels`, `backup` settings, volume quota resize (where the backend supports it).
- `PUT /deployments/{id}/hostnames` — shorthand for updating hostnames (also per-port).

**Lifecycle:**

| Method | Path | Notes |
|---|---|---|
| POST | `/deployments/{id}/start` | Idempotent; may return `409 insufficient_capacity` (§6.5). Optional `?service=`. |
| POST | `/deployments/{id}/stop` | Graceful in reverse dependency order; SIGTERM then SIGKILL after `stop_timeout_s`. Frees memory/CPU; keeps disk, ports, config. Optional `?service=`. |
| POST | `/deployments/{id}/restart` | Optional `?service=`. |
| POST | `/deployments/{id}/redeploy` | Re-pull images (all or `?service=`) and recreate; keeps volumes, ports, config. |
| DELETE | `/deployments/{id}?purge_volumes=true` | Full teardown (below). |
| POST | `/deployments/{id}/exec` | One-off command in a service; **disabled by default** (`features.exec`). |

**Delete ("remove any trace"):** stop all services (reverse order) → remove containers → remove the stack's networks → remove volumes and their quota project IDs (if `purge_volumes`, default true) → remove Podman secrets and materialized configs → remove images not used by any other deployment → remove firewall entries → release ports → remove logs → delete the DB record (a minimal tombstone of ID + time is kept 24 h for idempotency) → prune dangling layers. The response reports `freed_bytes` and what was removed.

### 5.3 Logs

- `GET /deployments/{id}/logs?service=web&tail=200&since=…&until=…&timestamps=true&stream=stdout,stderr` — NDJSON: `{"ts","service","stream","line"}`. Omit `service` for all services, interleaved.
- `follow=true` streams (chunked NDJSON, or SSE with `Accept: text/event-stream`).
- Log driver: **[DECISION]** `k8s-file` with size-capped rotation (default 50 MiB × 3 per container; configurable within an agent-wide cap) so logs can't fill the disk.
- Agent logs: `GET /agent/logs`.

### 5.4 Metrics & usage

Collected every 5 s (configurable) from `/proc`, `/sys/fs/cgroup`, `statfs`, and Podman stats:

- `GET /metrics/host` — CPU % (total, per core), load, memory/swap, disk per mount (bytes and inodes), network and disk I/O rates, allocated-vs-capacity for CPU/memory/disk/ports, container counts by state.
- `GET /metrics/host/history?from=…&to=…&resolution=60s` — history kept in the agent (24 h at 5 s, downsampled to 1 min for 7 days, in SQLite) so the CP can catch up after an outage.
- `GET /metrics/deployments`, `GET /deployments/{id}/metrics` (+ `/history`) — per stack and per service: CPU %, memory usage/limit/cache, OOM events, network, block I/O, PIDs, disk use (writable layer + volumes vs quota).
- `GET /metrics/prometheus` — Prometheus exposition of the same data.
- `GET /metrics/stream` — SSE with live samples.
- **Push option:** the agent can push compact batches to a CP-supplied URL, so the CP doesn't need to poll every agent.

### 5.5 Events

- `GET /events?since=…&follow=true` — lifecycle stream: `service.started|died|oom|unhealthy|crashloop`, `deployment.state_changed`, `deployment.ports_changed`, `quota.exceeded`, `host.disk_low`, `backup.completed|failed`, `config.applied`, …
- `PUT /agent/webhooks` — register a URL for signed event POSTs (Ed25519 signature by the agent), so the CP learns about crashes and OOMs immediately.

### 5.6 Backups (summary; details in §9)

| Method | Path | Description |
|---|---|---|
| POST | `/deployments/{id}/backups` | Take a backup now to a target. |
| GET | `/deployments/{id}/backups` | List backups known to this agent for the deployment. |
| GET | `/backups?target=…&prefix=…` | List/discover backups in a target (for restoring on another host). |
| POST | `/deployments` with `restore_from` | Restore a backup as a new deployment. |
| DELETE | `/backups/{id}` | Delete a backup object set. |

### 5.7 Status codes

`200/201/202/204` success · `400` validation · `401` auth/signature · `403` role not permitted · `404` unknown deployment/service · `409` conflict / insufficient capacity / state conflict · `413` body too large · `422` policy violation (unsupported compose key, unpullable image, bad post-deploy) · `429` rate limited · `503` agent not ready.

---

## 6. Runtime Behavior

### 6.1 Supported compose subset

The agent implements the Compose Specification subset below. Anything else fails validation with a named error (it is never silently ignored).

| Area | Supported | Notes |
|---|---|---|
| `services.*.image` | ✅ | Fully qualified names required (short-name mode enforcing). `build:` rejected. |
| `command`, `entrypoint`, `working_dir`, `user`, `hostname`, `init`, `stop_grace_period`, `stop_signal`, `labels`, `tty`, `stdin_open` | ✅ | `user` still runs inside the user namespace. |
| `environment` | ✅ | `env_file` rejected (no host files); use `environment` or CP `env`. |
| `ports` | ✅ | Short and long syntax, TCP/UDP, ranges. Host port and host IP are ignored; agent allocates. |
| `expose` | ✅ | Internal only. |
| `volumes` | ✅ named volumes, `tmpfs` | Host bind mounts rejected. `volumes_from` within the stack allowed. Read-only flags honored. |
| `configs` | ✅ inline `content:` | Materialized by the agent (read-only). `file:`/`external` rejected. |
| `secrets` | ✅ sourced from `env_secret` | Mounted via Podman secrets; `file:` rejected. |
| `depends_on` | ✅ | Conditions `service_started`, `service_healthy`, `service_completed_successfully`. |
| `healthcheck` | ✅ | |
| `restart` | ✅ | `no`, `always`, `on-failure[:n]`, `unless-stopped`. |
| `networks` | ✅ within stack | Stack-scoped names, `aliases`, `internal`. `external` and `host`/`none` modes rejected. |
| `deploy.resources.limits`, `mem_limit`, `cpus`, `pids_limit` | ⚠️ as requests | Clamped by overlay/agent policy; §6.4. |
| `deploy.replicas` | ⚠️ must be 1 | |
| `profiles` | ⚠️ | Ignored; all listed services start. |
| `extends`/`include` (local files), `env_file`, `build`, `devices`, `privileged`, `cap_add` (outside allowlist), `security_opt`, `pid`, `ipc`, `network_mode`, `sysctls`, `cgroup_parent`, `runtime`, `userns_mode`, `external` anything | ❌ | See §3.6. |

`docs/spec/compose-support.md` holds the authoritative key-by-key list with the tests that pin each behavior. The `dry_run` endpoint tells the CP exactly what a given file would do.

### 6.2 Resource enforcement

| Resource | Mechanism |
|---|---|
| Stack memory/CPU budget | Each deployment gets a **parent cgroup** (systemd slice `scagent-<id>.slice`, used via `--cgroup-parent`) with `memory.max` and `cpu.max` set from `resources`. Services inside share that budget, and can additionally carry their own limits. |
| Per-service memory | `--memory`, `--memory-swap` (swap off by default). **Mandatory** — see §6.4. |
| Per-service CPU | `cpu_millicores` → `--cpus` (hard cap) and optional `cpu_shares` (weight). |
| PIDs | `--pids-limit`. |
| Disk: writable layer | XFS project quota via Podman overlay `--storage-opt size=` (graph root on XFS with `prjquota`). |
| Disk: volumes | Podman local-volume `size` option (XFS project quota) where available, else agent-managed `xfs_quota` project IDs. |
| Disk: stack budget | At admission the agent verifies `sum(service layer quotas + volume quotas) ≤ resources.disk_quota_bytes`. Unspecified quotas take agent defaults. |
| Disk I/O (optional) | `io.max` via read/write BPS limits. |
| Host reservation | The agent reserves a slice (default 512 MiB RAM, 1 CPU-equivalent, 10 % disk) for the OS and itself; tenants live under a capped parent slice. |

### 6.3 Reconciliation and reboot handling

- On startup and every 30 s, the reconciler compares desired state (SQLite) with Podman: restarts services of `running` deployments (with crash-loop backoff), removes orphans labelled `scagent.managed=true` without a DB record, re-applies nftables sets/rules and the WireGuard interface and peers, and reclaims orphaned volumes/quotas/networks.
- After reboot, running stacks come back in dependency order, firewall rules and the tunnel are re-established *before* containers accept traffic, and host ports are unchanged. Stopped stacks stay stopped.
- Every multi-step operation is journaled, so a crash mid-deploy is rolled forward or cleaned up.
- Crash-looping services back off exponentially and emit `service.crashloop`.

### 6.4 Mandatory limits

An unbounded container can take down a memory-limited host, so every service **must** end up with a memory limit: from the overlay, from the stack budget divided by services lacking one, or from the agent default (`defaults.service_memory_bytes`, 512 MiB). If nothing determines a limit and defaults are disabled, validation fails.

### 6.5 Capacity model: run only what fits, stop what you don't use

Capacity is memory-bound with tens of stacks per host, and users manage it by stopping stacks they aren't using. So accounting is by state:

| Resource | Counted against capacity when… |
|---|---|
| Memory, CPU | The deployment is **running** (its stack budget or the sum of service limits). |
| Disk | The deployment **exists** (running or stopped): layer + volume quotas stay reserved. |
| Host ports | The deployment exists (ports stay reserved while stopped, so proxy config stays valid). |

- `GET /agent/capacity` returns totals, reserved (agent + OS), committed by running stacks, committed disk by stopped stacks, and what's free, so the CP can (a) decide placement for new deployments and (b) tell users "stop something to start this".
- `POST /deployments` and `POST …/start` return `409 insufficient_capacity` with `details: {resource: "memory", required, available, running_deployments: [...]}` when a deployment doesn't fit. Nothing is partially created or started.
- Stopping frees CPU/memory immediately. To free **disk** too, the CP can archive (backup, then delete) and restore later (§9) — same primitives as migration.
- Memory overcommit defaults to 1.0 (none), CPU 4.0×, disk 1.0×, configurable; `limits.max_deployments` default 50.

### 6.6 Host disk-pressure protection

Below a free-space threshold (default 10 %) the agent emits `host.disk_low`, refuses new deployments and starts (`409`), and prunes unused images and dangling layers. At a critical threshold (default 3 %) it stops stacks only if `disk_pressure_policy: "stop_largest"` is configured.

### 6.7 Concurrency

A per-deployment mutex serializes operations on the same deployment; a global semaphore limits concurrent image pulls (default 2) and backups (default 1) to protect I/O and memory on small hosts.

---

## 7. Server Setup & Installation

### 7.1 Supported base OS

**[DECISION]** **Ubuntu 24.04 LTS** first-class (Podman 4.9 in its repos, cgroup v2 default, cloud images everywhere). Debian 12 ships Podman 4.3, which is too old; Debian 13 has 5.4 but is untested. Fedora/Rocky/Alma follow later (SELinux considerations). amd64 and arm64.

### 7.2 What the installer sets up

One idempotent script, `install.sh`, does:

1. **Packages:** `podman`, `nftables`, `wireguard-tools`, `xfsprogs`, `uidmap`, `netavark` + `aardvark-dns`, `crun`, `curl`, `ca-certificates`, `openssl` (≥3), `jq`, `zstd`, `chrony`, `unattended-upgrades`.
2. **Kernel/sysctl:** cgroup v2 verified; WireGuard kernel support verified (built in since Linux 5.6, otherwise the `wireguard` module package is installed); `net.ipv4.ip_forward=1`; conservative `vm.overcommit_memory`; unprivileged user namespaces as required by `userns=auto`; swap accounting enabled where the kernel needs a boot parameter.
3. **Storage for quotas:** Podman's graph root (`/var/lib/containers`) must be on **XFS with `prjquota`**. Cloud root disks are usually ext4 and differ by provider, so the installer picks:
   1. an attached, empty **data disk** formatted XFS and mounted at `/var/lib/containers` (recommended for production: attach a data volume, which also makes cloud-level snapshots easy);
   2. otherwise a **sparse loopback XFS image** (`/var/lib/scagent/containers.img`, sized as a share of free space), loop-mounted with `prjquota` — works everywhere, including local test VMs, with a little I/O overhead;
   3. otherwise, if root is XFS, enable `prjquota` (reboot required).
   If none works, the agent starts with `capabilities.disk_quota=false` and rejects deployments that request disk limits rather than ignoring them.
4. **Podman config:** overlay driver, a dedicated container network pool (`10.89.0.0/16`, one /24 per network, never overlapping the WireGuard overlay), `containers.conf` (log driver/limits, default pids/ulimits, `no_hosts`), `registries.conf` (short-name mode `enforcing`), enable `podman.socket` and `podman-restart.service`.
5. **Firewall:** disable `ufw`/`firewalld`; install the base `scagent.nft` (default-deny inbound; no public API port in WireGuard mode, since the API binds to the tunnel IP; WireGuard UDP port `51820` open by default but closable, since WireGuard silently drops unauthenticated packets); enable `nftables.service`.
6. **Dirs/users:** `/etc/scagent` (0750), `/var/lib/scagent` (0700), `/var/log/scagent`.
7. **Agent binary:** download for the CPU arch from the GitHub Release, verify **checksum and Ed25519 signature** (§7.4), install to `/usr/local/bin/scagent`.
8. **systemd:** install/enable `scagent.service` (`After=network-online.target podman.socket nftables.service`, `Restart=always`, hardening from §3.7).
9. **Time sync:** `chrony` (request signatures need sane clocks; skew is reported in `/agent/health`).
10. **Setup code:** write `/etc/scagent/setup-code` (0600) if provided; the agent registers on first start (§4).

Installer inputs (flags or environment): `SCA_SETUP_CODE` (or `--join-code`), `SCA_VERSION` (default: latest release), `SCA_RELEASE_PUBKEY` (override for forks), `SCA_DATA_DEVICE` (explicit data disk), `SCA_LOOP_SIZE`, `SCA_WG_PORT`.

### 7.3 Delivery — one way for every cloud

Every major cloud accepts cloud-init user-data on stock Ubuntu/Debian images (AWS, GCP, Azure `customData`, DigitalOcean, Hetzner, Linode, Vultr, OCI…). The CP just includes:

```yaml
#cloud-config
write_files:
  - path: /etc/scagent/install.env
    permissions: "0600"
    content: |
      SCA_SETUP_CODE=sca1.eyJ1Ijoi...
      SCA_VERSION=v0.1.0
runcmd:
  - [ sh, -c, "curl -fsSL https://github.com/RestlessDev/simple-container-agent/releases/download/v0.1.0/install.sh | sh" ]
```

Pinning the version in the URL means the script itself is the immutable release asset, not a moving `main` branch. Optionally publish **pre-baked images** (Packer → AMI/GCE/Azure/DO snapshot/qcow2) later for faster boot; the script gives most of the benefit with no per-provider image maintenance. Provider-specific concerns (public IP allocation, security groups, data-disk attachment) live in CP-side docs; the agent only detects the provider for informational metadata.

### 7.4 GitHub hosting, releases, and signing (open source)

- **Repo and license:** `github.com/RestlessDev/simple-container-agent`, licensed **Apache-2.0**: `LICENSE` and `NOTICE` at the root, an SPDX header (`// SPDX-License-Identifier: Apache-2.0`) in every source file, and a CI license scan (e.g. `go-licenses`) so dependencies stay Apache-compatible (expected: `compose-go` and the Podman bindings are Apache-2.0, `wgctrl-go` is MIT; the scan verifies).
- **Install URL:** `https://github.com/RestlessDev/simple-container-agent/releases/latest/download/install.sh` for "latest", and `…/releases/download/vX.Y.Z/install.sh` for pinned installs. A short redirect domain can be added later without changing the mechanism.
- **CI (GitHub Actions + goreleaser):** on tag, build static `linux/amd64` and `linux/arm64` binaries, `.deb`/`.rpm`, `install.sh`, `checksums.txt`, and signatures; upload as release assets, and push the multi-arch `scagent-wg` proxy sidecar image (§3.5.5) to `ghcr.io/restlessdev/scagent-wg` with provenance. Also produce GitHub **artifact attestations** (SLSA provenance) for the binaries.
- **Signing:** `checksums.txt` is signed with an offline-held **Ed25519 release key**; the public key is embedded both in `install.sh` and in the agent binary (used by self-update). The installer verifies with OpenSSL 3 (`openssl pkeyutl -verify -rawin`), so no extra tools are needed. The signature protects against a compromised release-asset host or a tampered mirror; the pinned-version URL protects against a moved `main`. Forks set `SCA_RELEASE_PUBKEY`.
- **Reproducibility/supply chain:** `-trimpath`, pinned Go toolchain, dependency lockfile, `govulncheck` in CI, SBOM published with each release, `SECURITY.md` with a private disclosure address.
- **Version compatibility:** each agent release states the API versions it supports (`/agent/info`); the CP client library negotiates.

### 7.5 Packaging

goreleaser produces static binaries plus `.deb`/`.rpm` (same dependencies, unit file, sysctl drop-ins) for people who prefer `apt install`.

---

## 8. Fleet Management

Each app runs many agent hosts and adds more as capacity grows. Fleet-wide settings — above all the **proxy groups** — must reach every agent reliably and safely, including agents that are offline or freshly registered.

### 8.1 Fleet config bundle

A JSON document signed by the CP key:

```json
{
  "generation": 42,
  "issued_at": "2026-09-20T15:00:00Z",
  "cp_keys": [ {"id": "k2", "ed25519": "…", "role": "admin"}, {"id": "k1", "ed25519": "…", "role": "admin"} ],
  "data_path": "wireguard", "overlay": { "cidr": "10.77.0.0/16", "listen_port": 51820 },
  "core_endpoint": "core.example.com:51820",
  "proxy_groups": { "default": [ {"name":"core-1","wg_public_key":"…","tunnel_ip":"10.77.1.5","api":true} ], "eu-edge": [ {"name":"edge-eu-1","wg_public_key":"…","tunnel_ip":"10.77.2.5"} ] },
  "api_sources": [ {"cidr": "198.51.100.0/24"} ],
  "heartbeat_interval_s": 30,
  "min_agent_version": "0.1.0",
  "webhook_url": "https://cp.example.com/api/agents/events",
  "backup_targets": { "b2-main": { "endpoint": "...", "bucket": "...", "sealed_credentials": "..." } },
  "feature_flags": { "exec": false }
}
```

In WireGuard mode the agent API is reachable only from peers marked `"api": true` (normally the core deployment), and only on the tunnel interface; `api_sources` applies only in `direct` mode. `core_endpoint` (`host:port`) is where agents dial; DNS names are re-resolved periodically.

### 8.2 Sync mechanisms

- **Push:** the CP calls `PUT /agent/config` (or `/agent/network` for proxy groups alone) on every agent. Idempotent and declarative — safe to repeat, resend to stragglers, or run from a fleet job.
- **Pull:** agents fetch `GET {CP}/api/agents/{id}/config` (with `If-None-Match`/ETag) every heartbeat interval and on startup, so a new or returning agent converges without the CP tracking who missed what. Long-poll/SSE is an optional CP-side enhancement.
- **Apply rules:** verify signature against pinned CP keys → require `generation` > applied → validate (safety rails §3.5.3) → apply atomically → emit `config.applied` → report `applied_generation` in the next heartbeat.
- **Failure behavior:** invalid/unverifiable config is rejected and last-good stays; CP unreachable ⇒ existing rules and containers keep running unchanged.

### 8.3 What the CP should do (contract)

- Treat the fleet as *desired config + convergence*: bump `generation` on any change, show per-agent `applied_generation`, alert on lag.
- New agents need no manual proxy or peer changes: registration makes the CP allocate a tunnel IP and write the agent's peer into the core's `peers.d` (§3.5.5). Only *additional* proxy hosts need work: generate a key, add it to a group (`scactl proxies add …`), and give it its agent peers (`scactl wg proxy-config`). Replace proxies make-before-break (§3.5.3).
- Roll out agent upgrades in waves using `POST /agent/upgrade`, health-gated on `/agent/health` and heartbeat version.
- New hosts: create setup code → provision VM → agent registers and pulls current fleet config before it opens any published ports (default-deny until config is applied).

### 8.4 Per-agent labels

Labels from the setup code and registration (`pool`, `region`, `tier`, `disk_backend`) appear in `/agent/info` and heartbeats so the CP can target placement and rollouts. `scactl fleet status` (reference tooling) shows generation/version/capacity across agents for manual ops and testing.

---

## 9. Backup, Restore & Migration

Goal: move a deployment to another host — or park it cheaply — by backing it up to object storage and restoring it elsewhere. Local disk remains the primary persistence layer; the object store is for portability and disaster recovery.

### 9.1 Targets

S3-compatible endpoints (AWS S3, Backblaze B2's S3 API, Cloudflare R2, Wasabi, MinIO): `endpoint`, `region`, `bucket`, `prefix`, path-style option, credentials. Defined as **named targets** (`PUT /agent/backup-targets` or fleet config, credentials sealed and encrypted at rest) or supplied per request. Implemented with a standard S3 client (multipart, retries, checksums).

### 9.2 What a backup contains

```
<prefix>/<deployment_id>/<backup_id>/
  manifest.json        # format version, agent version, created_at, sha256 of every part
  spec.json.enc        # normalized compose, overlay, hostnames, port *requests* (not host ports), post_deploy, image references+digests
  secrets.json.enc     # sealed/env secrets, encrypted (needed to fully restore without the CP re-sending them)
  volumes/<name>.tar.zst.enc.000 … (chunked)
```

- Image **layers are not backed up**; the manifest records references and digests, and the restoring host pulls them (registry credentials sealed in `secrets.json.enc` or re-supplied).
- Host-specific details (host ports, IPs, container IDs) are deliberately excluded; the target host allocates its own.
- Everything except `manifest.json` is **client-side encrypted** (§3.8). Chunked AES-256-GCM, streaming (`tar | zstd | encrypt | multipart upload`) so a large volume never needs local temp space.
- Integrity: per-part SHA-256 in the manifest, and the manifest itself is authenticated by the data key.

### 9.3 Consistency modes

`backup.consistency`:

- `stop` **(default)**: stop the stack (in order), snapshot, restart it. Correct for databases; downtime is the snapshot duration. **Confirmed as the v1 default; `hooks` and `live` are optional extras.**
- `hooks`: run per-service `pre_backup`/`post_backup` **in-container** commands (e.g. `pg_dump`, `redis-cli save`, or a flush/lock) while the stack runs, then archive.
- `live`: archive running volumes directly — crash-consistent at best; documented as such.

Backups run under an I/O `nice` and bandwidth cap, and at most one at a time by default (§6.7).

### 9.4 Encryption keys

**[DECISION]** Envelope encryption with **per-app recipient keys**:

- Each backup gets a fresh random 256-bit **data key**, generated by the agent. It encrypts the backup parts (§9.2) and is then wrapped (HPKE) to each **recipient public key** and stored, wrapped, in `manifest.json`. The unwrapped data key never leaves the VM and is never reused across backups, so leaking one backup's key exposes only that backup.
- The CP defines the recipients when it defines a backup target (fleet config or `PUT /agent/backup-targets`). Default: **one app-level recipient key pair** held by the CP for all its deployments, plus a strongly recommended **second, offline recovery key** stored outside the CP's normal secret storage, so losing the CP's key doesn't strand every backup. Recipients can also be supplied per request, so per-deployment or per-tenant keys are possible later with no format change.
- **Restore:** the CP unwraps the data key from the manifest with its private key and hands it to the restoring agent as a sealed secret (§3.3). The bucket alone is useless, and agents never hold recipient private keys, so a compromised agent can't decrypt other deployments' backups (it can of course read its own running deployments' data).
- **Rotation:** add a new recipient going forward; existing backups can be re-wrapped by the CP (download the manifest, unwrap, re-wrap, upload it) without touching the data parts.

### 9.5 Scheduling & retention

`backup.schedule` (cron) and `backup.retain` (count or age) drive agent-side scheduled backups per deployment, with `backup.completed|failed` events. Retention pruning deletes old object sets on the target. CPs may instead drive backups themselves through the API.

### 9.6 Restore

`POST /deployments` with:

```json
{ "deployment_id": "app-7f3a9c-new", "restore_from": {
    "target": "b2-main", "backup_id": "2026-09-20T03-00-00Z", "source_deployment_id": "app-7f3a9c",
    "sealed_key": "<HPKE-sealed data key>" },
  "overrides": { "hostnames": ["blog.customer.com"], "resources": { … } },
  "start": true }
```

The agent capacity-checks first (disk for volumes, memory/CPU if starting), downloads and verifies parts, recreates volumes with their quotas, extracts, pulls images, creates the stack with fresh ports, applies hostnames, optionally runs `post_restore` hooks (in-container), and starts it. Response includes the new ports for the CP to route to.

### 9.7 Migration recipe (CP-orchestrated)

1. `POST /deployments/{id}/backups` on the old agent (`consistency: stop`) → operation completes.
2. `POST /deployments` with `restore_from` on the new agent → returns new host ports.
3. CP updates proxy routing to the new host; verifies health.
4. `DELETE /deployments/{id}` on the old agent (purges everything).

For minimal downtime, the CP can do a first `live` backup/restore to pre-seed, then a short `stop`-mode final sync (v2: incremental/delta backups). **Archive/unarchive** for freeing host disk (§6.5) is steps 1 and 4, then step 2 later.

---

## 10. Control Plane Contract (what an app must implement)

Because several different apps will act as CPs, the contract is kept small and lives in its own doc (`docs/spec/control-plane-contract.md`):

| Direction | Endpoint | Purpose |
|---|---|---|
| Agent → CP | `POST /api/agents/register` | Exchange setup token and agent public keys (incl. WireGuard) for identity, tunnel address, fleet config, and CP keys. |
| Agent → CP | `POST /api/agents/{id}/heartbeat` | Liveness, versions, applied generation, capacity. |
| Agent → CP | `GET /api/agents/{id}/config` | Pull signed fleet config (ETag). |
| Agent → CP | `POST` to `webhook_url` | Signed event delivery (optional). |
| Agent → CP | `POST` to metrics URL | Metrics push (optional). |
| CP → Agent | The whole `/v1` API (§5) | Commands, sent over the WireGuard tunnel to `https://<agent_tunnel_ip>:8443`. |

`pkg/client` (Go) provides the CP-side helpers: request signing, HPKE sealing, typed API client, setup-code generation, fleet-config signing, proxy-list management, and WireGuard peer-config generation for proxy hosts. A tiny `pkg/cpkit` (server-side helpers for the register/heartbeat/config endpoints, the overlay IP allocator, and writing/removing agent peers for the `scagent-wg` sidecar) is planned so a new app can become a CP in a few dozen lines. Other languages can implement the contract from the OpenAPI spec and test vectors published in `docs/spec/testvectors/`.

### 10.1 Routing and domains (reference design for the core's proxy)

The agent doesn't do DNS, tenant TLS, or routing; it provides what a proxy needs to route reliably. The pattern you've used before maps onto it directly:

- **Platform subdomains:** a wildcard record for `*.hosts.example.com` points at the core's public address (a wildcard CNAME to the proxy's name works). The CP assigns each deployment, or each HTTP port, a second-level name such as `blog-7f3a.hosts.example.com` and records it as a hostname on the deployment (§3.5.4).
- **Custom domains:** customers point their own domains (CNAME to a stable name such as `edge.hosts.example.com`, or A/AAAA records) at the core. The CP verifies ownership, adds the name to the deployment's hostnames, and the proxy starts routing it.
- **Routing table:** the CP owns `hostname → (agent tunnel_ip, host_port)`. The agent supplies stable ports (they don't change across stop/start, redeploy, or reboot) and reports the mappings through `GET /deployments`, `GET /hostnames`, and `deployment.ports_changed` events, so the CP can rebuild proxy config on startup and reconcile drift after a restart. The proxy configuration is regenerated dynamically on deploy, delete, and hostname changes (e.g. via Caddy's admin API, a Traefik HTTP provider, or an nginx/HAProxy reload).
- **TLS:** the proxy terminates tenant TLS: a wildcard certificate for `*.hosts.example.com` (ACME DNS-01), and per-domain certificates for custom domains (ACME HTTP-01/TLS-ALPN-01, or on-demand TLS gated by an "ask" endpoint that checks the CP's hostname table so only registered names can obtain certificates). Traffic to the container then travels as plain HTTP inside the WireGuard tunnel, which is already encrypted and authenticated.
- **Stopped stacks:** ports stay reserved, so routes don't change when a stack is stopped; the proxy can show a "stopped" page or return 502 based on the CP's own state.
- **Raw TCP and UDP can't be routed by hostname** (there is no `Host` header), but they can be routed by **port**. The CP allocates a **public port per service on the core** (a small range, e.g. `32000–32999`), and the core's L4 forwarder (nginx `stream`, HAProxy, Caddy layer4, or nftables DNAT) sends it, TCP or UDP, to that service's `tunnel_ip:host_port`. Users connect to `host1.hosts.example.com:32001` and `host2.hosts.example.com:32002`: both names resolve to the core, and the port alone selects the container, so the name is cosmetic (a per-deployment label, or even one shared name). Public ports must be unique across the whole core and stay stable for the life of a deployment so users' connection strings don't change. TLS-wrapped TCP protocols can additionally be routed by SNI on a shared port (TLS passthrough or stream SNI routing), for example PostgreSQL 17+ clients using `sslnegotiation=direct`. This shapes the core deployment: Docker publishes each port individually, so keep the public L4 range small or run the core with host networking (the WireGuard port `51820` is needed either way), and open that range in the core host's cloud firewall.
- **Security consequence:** because agents admit only the core's tunnel identity, tenant traffic can't reach a container without passing through the proxy and its authentication, rate limits, and logging.

---

## 11. Upgrades & Operations

- **Self-update:** `POST /agent/upgrade {version, url, sha256, signature}`; the agent verifies the Ed25519 signature against its embedded release key, downloads to a staging path, swaps the binary atomically, and lets systemd restart it, with automatic rollback if the new version fails its health check within 60 s. Running containers are unaffected (Podman owns them).
- **Config:** `/etc/scagent/config.yaml` for local, non-overridable settings (safety rails, ports, limits); CP-pushed config stored separately in `/var/lib/scagent/remote-config.json`.
- **Versioning:** API versioned in path (`/v1`); supported versions listed in `/agent/info`.
- **State loss:** agents are replaceable — the CP holds each deployment's spec and backups hold data. Volume data isn't backed up unless backups are configured; cloud disk snapshots of the data volume are a complementary option.
- **Agent observability:** structured JSON logs to journald, `/agent/health`, Prometheus metrics for API latency/errors/operation durations, audit log.

---

## 12. Local Development & Test Plan

### 12.1 Local virtualization setup

**[DECISION]** QEMU/KVM via libvirt with the official Ubuntu 24.04 **cloud image** and a **cloud-init NoCloud** seed ISO, exercising the same cloud-init path as real providers. (Multipass or Vagrant+libvirt are quick alternatives.) Scripts under `dev/`:

- `vm-up.sh` — fetch/cache image, create qcow2 overlay, build `user-data`/`meta-data` seed (`cloud-localds`), `virt-install --import`; variants **with** an extra virtual disk (data-disk XFS path) and **without** (loopback path). Install the agent either from a local build (served by a local HTTP server, with a dev release key) or from a real GitHub release.
- `fake-cp/` — minimal control plane implementing the §10 contract (register, heartbeat, config), fleet-config signing, setup-code generation; a `scactl` CLI for deploy/backup/etc.
- **MinIO** container on the host as the S3-compatible backup target; a local **`registry:2`** with htpasswd for private-image tests.
- `vm-down.sh` — destroy and clean up.
- libvirt NAT network (`virbr0`); the **core** runs on the host in Docker (fake CP + a stock proxy container + the `scagent-wg` sidecar, WireGuard endpoint `192.168.122.1:51820`) so the real tunnel path is exercised locally; a third VM acts as an "attacker" for allowlist tests; two agent VMs for fleet and migration tests; optionally a second core/proxy node for the multi-peer and make-before-break tests.

### 12.2 Test matrix

| Area | Test |
|---|---|
| Bootstrap | Fresh VM + user-data → registered/`active` within N minutes; installer idempotent; wrong/expired/reused setup code rejected; CP URL taken from the setup code (no rebuild needed to point at a different CP). |
| Install supply chain | Tampered binary or checksums fails verification; wrong release key fails; pinned-version and latest URLs both work. |
| Identity | Cloned VM refuses to start; agent key rotation works; decommission wipes state. |
| API auth | No/unknown client cert fails at TLS; bad signature 401; replayed nonce 401; stale timestamp 401; read-only role can't mutate. |
| Secrets | Sealed env/registry/backup credentials decrypt correctly; secrets absent from logs, `podman inspect`, DB dump, API responses. |
| Compose | Golden compose files (WordPress+MySQL, Nextcloud+Redis+Postgres, Gitea, multi-network, healthcheck-gated `depends_on`); each unsupported key rejected with the right error; YAML bomb rejected; interpolation cannot read agent env; dry run has no side effects. |
| Ports | Many ports per service; TCP and UDP both work end-to-end from an allowlisted proxy; ranges expanded; port cap enforced; ports **stable across stop/start, redeploy, reboot**. |
| Firewall | Published ports (TCP+UDP) **unreachable from the attacker VM/host on every interface** (including the public NIC), reachable only through the tunnel from an allowlisted proxy; **spoofed-source packets** (including UDP claiming a proxy's tunnel or public IP) from the attacker are dropped; verified after reboot and container restart; IPv4 and IPv6; API port only from CP; metadata IP, host services, and the overlay range unreachable from containers; no cross-stack traffic. |
| Proxy groups | Adding/removing a proxy propagates by push and by pull; a removed proxy loses access within one heartbeat; an offline agent converges on return; stale generation ignored; over-broad CIDRs (direct mode) and peers outside the overlay rejected by safety rails; CP cannot downgrade `wireguard` to `direct`; make-before-break shows no dropped connections; DNS-resolved entries (direct mode) refresh and survive resolver outage. |
| Hostnames | Change hostnames live; `GET /hostnames` and `GET /hostnames/{name}` correct incl. wildcards; hostnames have no effect on access control. |
| Routing (reference) | Wildcard-subdomain and custom-domain requests reach the right agent port through the tunnel; a hostname change re-routes without touching the agent's firewall; `GET /hostnames` reconciles the routing table after a simulated CP restart; raw TCP and UDP public-port forwarding to `tunnel_ip:host_port` works end to end. |
| Data path (WireGuard) | HTTP, raw TCP, and UDP all traverse the tunnel end-to-end; captured traffic on the public NIC is ciphertext; peer with wrong key gets no access; proxy IP change (roaming) keeps working; MTU/MSS correct at 1500 and 1460 underlay (large UDP datagrams, large HTTP bodies); **overhead measured** with `iperf3` and request-latency comparison, direct vs tunnel, on the smallest supported VM size; key rotation without downtime. |
| Dockerized core | Control-plane/proxy container + `scagent-wg` sidecar (shared network namespace) reaches agents over the tunnel with no NAT, for both API calls and tenant traffic; registering a new agent adds its peer automatically via `peers.d` and decommission removes it; an agent behind NAT or with a changed public IP reconnects (core endpoint stable); core-endpoint DNS re-resolution works; the agent API is **not reachable on the agent's public IP** (a port scan finds no open TCP ports, and UDP `51820` stays silent to unauthenticated packets); the host-networking variant also works; public listeners published on the sidecar; sidecar restart re-establishes the tunnel; the proxy's private key is generated on first start and never leaves the host; the sidecar reports a clear error on kernels without WireGuard. |
| Overlay addressing | Agent refuses to bring up `wg-sca` and reports `overlay_conflict` when the overlay overlaps a local route/interface (VPC subnet, Docker/Podman network); the default range works on Ubuntu/Debian cloud images and on local libvirt; Podman's network pool never overlaps the overlay. |
| Limits | Memory hog OOM-killed at limit; CPU burner capped near `cpu_millicores`; stack-level cgroup cap constrains the sum of services; disk writes past quota fail with `ENOSPC` while host has space; PID bomb contained; service without limits gets the default. |
| Capacity | Fill host with stacks → next deploy `409` with details; stop one → deploy succeeds; stopped stack still holds disk and ports; start of a stopped stack refused when memory is short. |
| Post-deploy | Success/failure/timeout; `fail_deployment` vs `ignore`; runs only in-container. |
| Lifecycle | Start/stop/restart/redeploy idempotent; per-service operations; `PUT` recreates only changed services; **delete leaves no trace** (diff of `/var/lib/containers`, `nft list ruleset`, networks, volumes, secrets, quota projects, listening sockets before/after). |
| Logs/metrics | Tail/follow/rotation caps; per-service filtering; host/container numbers vs `top`/`free`/`df`/`podman stats`; history retention; SSE. |
| Backup/restore | Backup to MinIO; bucket contents unreadable without key; restore on a second VM reproduces data byte-for-byte; corrupted part detected; wrong key fails; `hooks` mode with a Postgres dump; scheduled backups and retention; restore refused when capacity insufficient. |
| Migration | Full recipe old→new agent with a stateful stack; new ports reported; old side fully purged; archive → unarchive cycle. |
| Resilience | `kill -9` agent mid-deploy → reconciler recovers; reboot → stacks/ports/firewall restored; disk fill → `host.disk_low` and refusal; Podman socket killed → degraded then healthy; CP down → containers unaffected. |
| Upgrade | Self-update success; automatic rollback on a deliberately broken build; version skew between CP client and agent. |
| Portability | Same suite on Ubuntu 24.04 (amd64, arm64 via QEMU optional); smoke test on ≥2 real clouds (DigitalOcean + AWS/GCP) with identical user-data, including the **GitHub-hosted installer**. |

CI: unit tests plus integration tests against a real Podman on a privileged runner or nested-virt VM; the full VM suite nightly and on release.

---

## 13. Repository Layout & Milestones

### 13.1 Layout

```
simple-container-agent/            # agent implementation + finished, public-facing docs
├── cmd/scagent/                   # daemon
├── cmd/scactl/                    # reference CLI (deploy, fleet status, backup, ...)
├── pkg/client/                    # CP-side library: signing, sealing, typed API client
├── pkg/cpkit/                     # optional CP-side server helpers (register/heartbeat/config, overlay allocator, peers.d writer)
├── internal/
│   ├── api/                       # HTTP handlers, pinned-key mTLS, signature middleware
│   ├── compose/                   # compose-go parsing, policy engine, translator
│   ├── crypto/                    # HPKE, signing, key mgmt, at-rest encryption
│   ├── podman/                    # libpod client wrapper
│   ├── firewall/                  # nftables sets/rules, DNS refresh (direct mode)
│   ├── wireguard/                 # wg-sca interface, peers, MTU, status (wgctrl-go)
│   ├── quota/                     # XFS project quota manager
│   ├── capacity/                  # accounting and admission control
│   ├── metrics/                   # collectors and history store
│   ├── reconcile/                 # desired-vs-actual loop
│   ├── register/                  # setup code, bootstrap, heartbeat, fleet config sync
│   ├── backup/                    # S3 client, streaming archive/encrypt, restore
│   └── state/                     # SQLite
├── install/                       # install.sh, systemd unit, nft base rules, sysctl
├── proxy-wg/                      # scagent-wg sidecar image for the Docker-hosted core/proxy (Dockerfile, entrypoint, peers.d watcher)
├── dev/                           # vm-up.sh, fake-cp, MinIO/registry rig, seed templates
├── .github/workflows/             # CI, release (goreleaser, signing, attestations)
└── docs/                          # finished, public-facing docs (copied from simple-container-agent-docs as they stabilize)
    ├── spec/simple-container-agent.md
    ├── spec/control-plane-contract.md
    ├── spec/compose-support.md
    └── api/openapi.yaml                 (to write)

simple-container-agent-docs/       # separate, private repo: working docs (in-progress specs, sprint plans, ADRs)
├── spec/                          # working specification and API guide
├── sprints/                       # sprint plans and task files
└── adr/                           # architecture decision records
```

**Go module and tags.** A single `go.mod` at the repo root with module path `github.com/RestlessDev/simple-container-agent`. CI creates `vX.Y.Z` tags (binaries, install script, images, and the importable `pkg/client` for your control planes) on each release.

### 13.2 Milestones

1. **M0 — Skeleton & dev rig:** Go module, libvirt scripts, fake CP + `scactl`, installer that gets Podman + XFS quota storage working, GitHub Actions build/release with signing. *Exit:* installer from a GitHub release yields a VM where `podman run` with a disk quota works.
2. **M1 — Core lifecycle:** single-service then multi-service **compose** translation, policy engine, port allocation (TCP/UDP), SQLite, reconciler, deploy/list/get/stop/start/delete, capacity accounting and `409`s.
3. **M2 — Security:** pinned-key mTLS, request signing, HPKE-sealed secrets, setup-code registration, WireGuard data path (agent side plus the `scagent-wg` proxy sidecar image), nftables proxy groups + egress rules, safety rails, container hardening.
4. **M3 — Fleet & observability:** signed fleet config with push+pull and generations, hostnames + index, logs API, host/service metrics + history, events/webhooks.
5. **M4 — Limits & operations:** stack cgroup budgets, layer/volume quotas, post-deploy hooks, `PUT` diffing/redeploy/PATCH, self-update + rollback, decommission, `.deb` packaging.
6. **M5 — Backup & migration:** S3 targets, encrypted streaming backup/restore, scheduling/retention, migration and archive flows.
7. **M6 — Multi-cloud validation:** run on DO, AWS, GCP, Azure with identical user-data, including WireGuard connectivity and MTU per provider; document provider quirks.

---

## 14. Decisions Log & Open Questions

Resolved so far: hostname enforcement dropped (access control is by proxy only); proxy → agent path over the public internet secured with WireGuard; the control plane and proxy are bundled in one Docker-hosted **core deployment** with a WireGuard sidecar, and the tunnel carries the agent API as well as tenant traffic; agent VMs open no inbound ports (API on the tunnel IP, agents dial the core); agent peers on the core are managed automatically via `peers.d`; domain routing stays in the core's proxy (wildcard platform subdomains plus custom domains, §10.1); backup stops the stack, snapshots, and restarts it; Apache-2.0; repo is `github.com/RestlessDev/simple-container-agent`; Dockerfile `build:` out of scope for v1; secrets persisted encrypted at rest by default; backup keys are per-app recipient keys plus an offline recovery key (§9.4); overlay default `10.77.0.0/16`, validated by the agent.

Remaining questions: none currently block M0/M1. Most recently resolved: non-HTTP ports are exposed as **public ports per service on the core**, forwarded at L4 to the agent, with SNI routing for TLS-wrapped protocols as an optional later addition (§10.1); and the core's WireGuard endpoint is a stable **DNS name** that agents re-resolve (§3.5.5).
