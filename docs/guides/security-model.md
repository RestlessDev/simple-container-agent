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
4. **Least privilege.** The daemon runs as a confined user, workloads run
   in their own name-space (user-name-space remapping), and admin
   operations require an `admin`-role key.

## Assets and threat actors

- **Assets:** the host, tenant workloads and data, signing/exchange keys,
  sealed secrets, backups, control-channel integrity.
- **Actors:** an unauthenticated network actor; a non-admin principal (a
  CP key with read-only role); a compromised deployment; a malicious
  control-plane operator with a valid key; a compromise of release
  integrity.

## Controls by property

### Transport and application authentication

- Every request is over mTLS (agent pins the CP's TLS client SPKI) and
  carries an Ed25519 request signature over canonical JSON plus the prior
  UID for replay prevention (§7 of the spec). `signature`/`stale`/
  `replayed` are distinct `unauthorized` reasons.

### Tenant isolation

- Workloads run as Podman containers isolated from the host and from each
  other, with user-name-space remapping so container root is not host
  root. The agent fabricates published ports over an encrypted WireGuard
  tunnel rather than exposing them on the host interface.

### Host firewall

- The agent manages `nftables`. Under a valid fleet config the `input`
  chain is **fail-closed**: it ends in an explicit drop, with rules opened
  only for the desired sources (admin SSH CIDRs, published ports, tenant
  traffic). A stale or invalid config leaves the last-good rules in place.

### Backups

- Backups are encrypted client-side with an AES-256-GCM stream; the data
  key is wrapped (HPKE) to the owner's recipient keys, and the archive
  carries a manifest MAC (HMAC-SHA256) computed over the canonical manifest
  minus `mac`. Tampering, missing parts, a wrong key, or a bad MAC is
  detected at verify/restore. Keep the recipient keys; without them even
  the agent cannot decrypt.

### Secrets at rest

- Sensitive values (e.g. S3 credentials for backup targets) are stored
  encrypted at rest with context-bound AAD so a sealed value cannot be
  replayed against a different target or deployment.

### Config integrity

- Fleet configuration is a **signed bundle** (Ed25519 over canonical JSON
  minus `signature`), verified against pinned CP keys, and applied only when
  the generation is strictly newer. Invalid or unverifiable config is
  rejected and the last-good state stays.

### Update integrity

- Self-updates verify an Ed25519 release signature over
  `scagent-release-v1\n<version>\n<sha256>`, download over https from
  pinned hosts, check the checksum, self-test, then atomically swap keeping
  `scagent.prev`. A binary that does not report healthy back in 60 seconds
  is rolled back.

## Test coverage

The suite includes signing-vector tests, firewall fail-closed tests, and
backup tamper tests, and runs under the race detector (`make test-race`)
before every merge. See `CONTRIBUTING.md` for how to add a regression test
for any new behavior.
