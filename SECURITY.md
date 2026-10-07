# Security Policy

## Reporting a vulnerability

Please report security vulnerabilities privately so they can be fixed
before disclosure. Public issue trackers are not a safe channel for
security findings.

**Contact:** open a private security report on the GitHub repository if one
is configured; otherwise email the project maintainers directly (see the
`NOTICE` file for identities). Do **not** file a public issue for a
security bug.

Please include:

- the affected version and, if possible, the commit that introduced the
  issue;
- a description of the vulnerability and its impact;
- a minimal reproduction or, failing that, a step-by-step walk-through;
- your suggested fix, if you have one.

You do not need to research a proof of concept — a clear description of the
trigger and effect is enough.

## Supported versions

A security fix is backported to the newest tag and, when it is a
straightforward apply, to the previous tag. Older releases are not
supported unless explicitly stated otherwise.

## Severity expectations

We treat as high severity anything that lets an unauthenticated network
actor (or a non-admin principal) read, tamper with, or take down data or
control traffic: signing-key compromise, firewall bypass, tunnel decryption,
privilege escalation from a deployment to the host, or exposure of sealed
secrets.

## Security-relevant properties of this system

- Every API request is mutually-authenticated (mTLS) and signed; the agent
  holds a pinned set of control-plane keys and rejects unsigned or
  stale-replayed messages.
- Tenant workloads are isolated from the host and from each other
  (user-name-space remapping), and the host firewall is fail-closed under a
  valid fleet config.
- Backups are encrypted client-side; the data key is wrapped to the owner's
  public keys, and the archive carries a manifest MAC so tampering is
  detected.
- Remote management and updates require possession of the release-signing
  key.

## Disclosure process

1. Reporter sends the finding privately.
2. Maintainer acknowledges within 3 working days and works up a fix and a
   regression test.
3. A fixed release is tagged security (or a coordinated release is made if
   the issue is active in the wild).
4. The finding is disclosed publicly with the fix, crediting the reporter
   unless they prefer not to be named.

## Out of scope

Vulnerabilities in Podman, the Linux kernel, or third-party distributions
should go to those projects. `simple-container-agent` relies on the host
being dedicated and locked down; a compromised host is outside this policy.

## Security automation

The test suite runs under the race detector and includes signing-vector,
firewall-fail-closed, and backup-tamper tests (see `docs/security-model` in
the guides). `make check` runs them before every merge.
