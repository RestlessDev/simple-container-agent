# Troubleshooting Guide

This guide helps operators diagnose the common failure modes of a VM
running `simple-container-agent`.

## First step: run the self-check

```bash
scagent doctor
```

It prints health lines in order: system, ordering, firewall, identity,
storage, control-plane connectivity, tunnel, and registration. A line
prefixed `FAIL` is a real problem; `WARN` is informational. `doctor` exits
non-zero when any `FAIL` is present. Start every diagnosis here — it
wires the most likely causes.

## Symptoms, causes, fixes

### The control plane cannot reach the agent (TLS/signature errors)

- **mTLS / hostname mismatch:** the agent pins the control-plane's TLS
  client SPKI. Verify the cert the agent holds matches the CP's current
  key.
- **`signature` / `stale` / `replayed` errors:** the request signature is
  wrong, too old (clock skew), or replayed. Check both clocks and that the
  request's canonical JSON matches the spec; a mismatch in key ordering is
  the usual cause of `invalid_config`.

### A deployment fails with `insufficient_capacity`

The deployment's requested limits exceed the VM's available capacity.
Reduce the request or free capacity (`POST /v1/agent/decommission` after
stopping deployments). `GET /v1/agent/capacity` shows the current
envelope.

### Backups fail verification

You get `backup_verification_failed` (422) with details:

- **A part is missing or corrupt** — re-create the backup.
- **The manifest signature/auth failed** — the archive was tampered with
  or the manifest MAC does not match. Do not trust this backup.
- **The key is wrong** — the operator opening the archive does not hold
  the recipient key that wrapped the data key.

### The firewall is fail-closed

Under a valid fleet config the input chain ends in an explicit drop. If
you cannot reach services, check the applied fleet config and that the
desired allow-rules (admin SSH CIDRs, published ports) are present.
`scactl` uses the admin key over the API, so it does not depend on the
public firewall unless you closed SSH.

### The agent cannot apply a new fleet config

`Apply rules` require: a verifiable signature against pinned CP keys, a
`generation` strictly greater than the applied one, and passing local
safety rails. `applied_generation` is reported on the next heartbeat. A
flat-plining generation usually means the CP is not sending a newer,
valid bundle.

### Self-update rolled back

The updated binary did not report healthy within 60 seconds, so the agent
swapped back to `scagent.prev`. Check the new version's changes, then
retry. The previous binary is preserved for manual rollback.

## Logs

`journalctl -u scagent -f`. The agent logs structured lines; grep for the
deployment id or operation id. Non-root users use `scagent doctor logs`.

## Escalation

If the agent's own state is inconsistent, decommission and re-register.
Contact the maintainers per `SECURITY.md` for anything that looks like a
security issue rather than an operational one.
