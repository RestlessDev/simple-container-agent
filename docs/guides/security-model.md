# Security Model

This guide states the security properties of `simple-container-agent`, the
threat model, and the controls that enforce each property. For reporting a
vulnerability, see `SECURITY.md`.

## Principles

1. **Fail closed.** Wherever a decision cannot be verified, refuse. The
   firewall drops by default under a valid fleet config; the API rejects
   unsigned, stale, or replayed requests; a backup whose manifest MAC does
   not verify is not trusted.
2. **Mutual authentication.** The agent and control plane authenticate
   each other on every channel: mTLS for transport, request signatures for
   application-level authN, and a pinned key set for long-lived trust.
3. **Defense in depth.** Authentication, tenant isolation, firewall, and
   client-side encryption are independent layers; no single compromise
   grants the host, tenant data, or backups.
4. **Least privilege.** The daemon runs as root (rootful Podman) inside a
   hardened systemd unit (`ProtectSystem=strict`, a bounded capability
   set, `NoNewPrivileges`); every deployment runs in its own user
   namespace (container root maps to an unprivileged host range), and
   mutating API calls require an `admin`-role key.

## Assets and threat actors

- **Assets:** the host, tenant workloads and data, signing/exchange keys,
  sealed secrets, backups, control-channel integrity.
- **Actors:** an unauthenticated network actor; a non-admin principal (a
  CP key with read-only role); a compromised deployment; a malicious
  control-plane operator with a valid key; a compromise of release
  integrity.

## Controls by property

### Transport and application authentication

- Every request is over TLS 1.3 mutual TLS (the agent pins the CP's
  client-certificate SPKI; the CP pins the agent's) and carries an
  Ed25519 signature over a canonical request string (method, path, sorted
  query, timestamp, nonce, body hash — README §7.2). Timestamps outside
  ±60 s and repeated nonces are refused; `signature`, `stale` and
  `replayed` are the only `unauthorized` reasons, so a caller learns
  nothing about which keys exist.

### Tenant isolation

- Workloads run as Podman containers isolated from the host and from each
  other, with user-namespace remapping so container root is not host
  root, a dropped capability set, `no-new-privileges`, PID and memory
  limits, and per-stack networks. Published ports bind to the tunnel IP
  and are reachable only from proxy-group peers; tenants cannot reach the
  host, the metadata service, private ranges or the overlay (README
  §13.5).
- Relaxations are opt-in three times over (README §12.5): the operator's
  local `features.allow_setuid` / `features.nested_containers` /
  `features.image_builds` (default off, and the ceiling), the CP's fleet
  `feature_flags`, and a per-service overlay request signed by a pinned
  CP key. Compose text can never ask for them.
- `allow_setuid` only turns off `no-new-privileges`: a process can become
  root inside the container, which in the deployment's user namespace is
  an unprivileged host user with the default capabilities, seccomp and
  LSM confinement.
- The `builder` profile adds `SYS_CHROOT` and `SETFCAP` inside the user
  namespace and replaces Podman's AppArmor profile with
  `scagent-builder`, which allows mounts and enforces only its `deny`
  rules (complain mode). `no-new-privileges`, seccomp, the user
  namespace, cgroup limits and network isolation are unchanged. AppArmor
  is no longer a second barrier for that service, so the user namespace
  and seccomp carry the isolation.
- The `nested` profile adds `SYS_ADMIN` inside the user namespace,
  `/dev/fuse`, `/dev/net/tun`, `label=disable` and unmasked `/proc/*`, and
  widens the deployment's id range to five blocks. The user namespace,
  cgroup limits, firewall and network isolation are unchanged; nested
  containers share the outer container's cgroup and network namespace.
  What grows is the kernel attack surface reachable from that service
  (user-namespace, mount and FUSE code): leave it off on hosts that run
  untrusted tenants.

### Host firewall

- The agent manages `nftables`. Under a valid fleet config the `input`
  chain is **fail-closed**: it ends in an explicit drop, with rules opened
  only for the desired sources (admin SSH CIDRs, published ports, tenant
  traffic). A stale or invalid config leaves the last-good rules in place.

### Backups

- Backups are encrypted client-side with chunked AES-256-GCM streams; the
  data key is wrapped (HPKE) to the recipient keys (agents never hold
  recipient private keys), and the manifest carries a MAC (HMAC-SHA256)
  over the canonical manifest minus `mac` and `recipients`. Tampering, missing parts, a wrong key, or a bad MAC is
  detected at verify/restore. Keep the recipient keys; without them even
  the agent cannot decrypt.

### Secrets at rest

- Secrets arrive sealed to the agent's own X25519 key (HPKE, README §8)
  with context-bound AAD, so a sealed value cannot be replayed against a
  different field, target or deployment. They are stored encrypted at rest
  (XChaCha20-Poly1305 under a local data key) and never returned by the
  API.

### Config integrity

- Fleet configuration is a **signed bundle** (Ed25519 over canonical JSON
  minus `signature`), verified against pinned CP keys, and applied only when
  the generation is strictly newer. Invalid or unverifiable config is
  rejected and the last-good state stays.

### Update integrity

- Self-updates verify an Ed25519 release signature over
  `scagent-release-v1\n<version>\n<sha256>` with the release key compiled
  into the agent, download over https from GitHub or the release host
  the agent was installed from, check the checksum, then atomically swap keeping
  `scagent.prev`. A binary that does not report healthy back in 60 seconds
  is rolled back.

### Host updates

- The installer turns on automatic security updates. Updates that need a
  restart are reported to the CP and, when its fleet config allows it,
  applied by a planned restart. A plan can be delayed by at most
  `max_delay_hours` (7 days by default), so a host cannot be left on an old
  kernel by repeated delays.
- Moving the restart needs an admin key, like every other change. The
  signed fleet config turns the feature on; local
  `features.host_restarts: false` forbids it.

## Test coverage

The suite includes signing-vector tests, firewall fail-closed tests, and
backup tamper tests, and runs under the race detector (`make test-race`)
before every merge. See `CONTRIBUTING.md` for how to add a regression test
for any new behavior.
