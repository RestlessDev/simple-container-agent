# Operator Guide

This guide is for the operator who runs and maintains a VM hosting
`simple-container-agent`.

## What the agent does

`simple-container-agent` is a single Go daemon, `scagent`, that manages
Podman containers (compose-style stacks) on a dedicated VM on behalf of a
control plane. It enforces resource limits, publishes container ports over
an encrypted WireGuard tunnel, manages the VM firewall, and reports logs,
metrics, capacity and lifecycle events to the control plane over a
mutually-authenticated TLS API.

## Installation

```bash
curl -fsSL https://install.sccontainer.io | sh
```

The installer places the daemon at `/usr/local/bin/scagent`, installs a
systemd unit `scagent.service`, and prints next steps. Registration (the
VM joining a control plane) is typically driven by the control plane via a
registration script (`scagent register` or the control-plane pushed
fleet config).

## Day-2 operations

The daemon exposes a small admin surface, `scactl`, and an admin API on
the agent. Prefer the control plane for day-2 changes; `scactl` is the
on-host escape hatch for a locked-out VM. It is protected by mTLS with a
pin to a locally configured admin key.

### Lifecycle

- `systemctl status scagent` — health of the daemon.
- `scagent doctor` — on-host self-check (returns non-zero and prints
  FAIL lines when something is broken).
- Restart: `systemctl restart scagent` (running containers are owned by
  Podman, so an agent restart never restarts tenant workloads).

### Inspecting deployments

- `scactl deployments` — list deployments.
- `scactl deployment get <id>` — a deployment's detail and state.
- `scactl deployment logs <id> [--service s]` — container logs.
- `scactl deployment metrics <id>` — live metrics.

### Backups

Backups are client-side encrypted and stored to configured S3-compatible
targets.

- `scactl backup list` — list targets and recent backups.
- `scactl backup create <id> --target T` — start a backup.
- `scactl backup verify <id> --backup-id B` — verify a backup's manifest
  and parts.
- `scactl backup restore <id> --backup-id B --target T` — restore.

## Health and failure model

`scagent doctor` checks ordering, the firewall, identity, storage,
connectivity to the control plane, the WireGuard tunnel, and whether
registration is valid. A FAIL line means the item is broken; a warning
line is informational.

If the agent loses the control plane it keeps running and managing local
workloads; it cannot apply new fleet config until it reconnects. The
typical recovery is to fix connectivity and (if the agent rotated its
state) re-establish a signed fleet bundle.

## Logs

The agent logs structured (slog) lines to stderr/journald. `journalctl
-u scagent`, or `scagent doctor logs` when running as a non-root user.

## Uninstalling

```bash
systemctl disable --now scagent
scagent uninstall
```

Uninstall removes the unit, the binary, and (with `--purge`) the agent's
state under its data directory. It does not touch tenant containers or
images unless asked with `--purge-containers`.
