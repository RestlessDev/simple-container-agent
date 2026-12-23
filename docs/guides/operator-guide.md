# Operator Guide

For the person who runs the VMs that host `simple-container-agent`. Installation itself is described in the [README](../../README.md#deploying-agents-to-new-vms) and in [`docs/deploy/install.md`](../deploy/install.md).

## What runs on the VM

| Component | Where |
|---|---|
| `scagent` daemon | `/usr/local/bin/scagent`, unit `scagent.service` (`scagent run --config /etc/scagent/config.yaml`), runs as root with systemd hardening (rootful Podman). |
| Firewall loader | `scagent-firewall.service`: applies the agent's nftables table (`inet scagent`) before containers start at boot. |
| Upgrade watchdog | `scagent-update.service`: restores the previous binary (`scagent.prev`) if an upgraded agent fails to start. |
| Local config | `/etc/scagent/config.yaml` (never overwritten by the installer or the CP). |
| State | `/var/lib/scagent` (SQLite state, identity keys under `keys/`, audit log) — the data disk mount point. |
| Containers | Rootful Podman, graph root `/var/lib/scagent/containers`; every container carries the `scagent.managed=true` label. |

Running containers belong to Podman: restarting or upgrading the agent never restarts tenant workloads.

## Everyday commands

- `systemctl status scagent`, `journalctl -u scagent -f` — daemon status and structured logs (grep for a deployment or operation id).
- `scagent doctor` — checks podman, state, identity, registration, nft, wireguard, quota and disk; prints one line per check and exits non-zero if any fails.
- `scagent config check` — validate `/etc/scagent/config.yaml` (also run at startup); apply edits with `systemctl restart scagent`.
- `scagent version`.
- `podman ps --filter label=scagent.managed=true` — the managed containers (read-only inspection; change things through the API).

## Local configuration

`/etc/scagent/config.yaml` holds the settings the CP cannot override (README §18.2). The ones operators change most:

| Key | Default | Meaning |
|---|---|---|
| `firewall.admin_ssh_cidrs` | `[]` | CIDRs allowed to SSH once the firewall is applied. Empty closes SSH. The installer sets it from `SCA_ADMIN_SSH_CIDRS`. |
| `features.exec` | `false` | Whether `POST /deployments/{id}/exec` may be enabled at all (the CP must also set the `exec` fleet flag). |
| `features.allow_setuid` | `false` | (This and the other `features.*` switches can be turned on at install time with `--enable-features`.) Whether the CP may turn off `no-new-privileges` for a service (`sudo` in workspaces); the CP must also set the `allow_setuid` fleet flag. |
| `features.nested_containers` | `false` | Whether the CP may give a service the `nested` profile (Podman inside the container); the CP must also set the `nested_containers` fleet flag. Check `scagent doctor`. Leave off for untrusted tenants. |
| `features.image_builds` | `false` | Whether the CP may give a service the `builder` profile (Buildah inside the container); the CP must also set the `image_builds` fleet flag. On AppArmor hosts it needs the `scagent-builder` profile, which the installer loads. Check `scagent doctor`. |
| `features.host_restarts` | `true` | Whether the CP may plan restarts of this host for updates that need one. Nothing restarts until its fleet config turns them on. |
| `logs.max_size` | `50MiB` | Largest log of one container; when it is reached the log starts over. Applies to containers created afterwards. |
| `nested.idmap_blocks` | `5` | User-namespace blocks (65,536 ids each) for a deployment with a nested service. |
| `nested.seccomp_profile` | `""` | Seccomp JSON for nested services; empty uses Podman's default. |
| `nested.apparmor_profile` | `""` | AppArmor profile for nested services (for example `unconfined` where `kernel.apparmor_restrict_unprivileged_userns=1` blocks nested user namespaces); empty keeps Podman's default. |
| `limits.max_shm_bytes` | `2GiB` | Largest compose `shm_size` accepted. |
| `limits.nested_pids_limit` | `4096` | PID limit of nested services without their own `pids_limit`. |
| `features.registry_allowlist` | `[]` | Registry hosts tenants may pull from (empty = any). |
| `limits.max_deployments` | `50` | Deployment count limit. |
| `limits.overcommit.{cpu,memory,disk}` | `4.0 / 1.0 / 1.0` | Overcommit factors. |
| `limits.reserve_memory`, `limits.reserve_cpu_millicores` | `512MiB`, `1000` | Reserved for the OS and agent. |
| `ports.range` | `[20000, 39999]` | Host-port range for published ports. |
| `disk.low_free_percent` | `10` | Below this, new deployments/starts are refused and images pruned. |
| `backup.recovery_public_key` | — | Offline X25519 key (base64) added to every backup. |
| `backup.staging_dir`, `backup.bandwidth_limit`, `backup.allow_insecure_endpoint` | — | Backup staging location, upload cap, plain-HTTP S3 for MinIO in development. |
| `wireguard.allow_direct` | `false` | Permit direct mode (no tunnel); development and trusted private networks only. |
| `firewall.allow_broad_cidrs` | `false` | Permit proxy-group prefixes broader than `/16` (`/48`) in direct mode. |

## Operating system updates and restarts

The installer turns on `unattended-upgrades` (`/etc/apt/apt.conf.d/60scagent`), so security updates install themselves daily. Install with `--no-auto-updates` to manage updates yourself. A host installed before v0.2 gets this when you run the installer again.

apt never restarts the host. When an update needs a restart, the agent reports it to the CP and, if the fleet config has a `host_restarts` policy, restarts in the nightly window with at least 24 hours' notice; the CP can move the time (README §18.6).

- `scactl host-restart` shows whether a restart is needed and when it is planned; `--at TIME` moves it.
- You can restart the host yourself at any time with `sudo reboot`. The agent reports that restart too.
- After any restart, the firewall, the tunnel and then every container that was running come back, on the same ports. A container that had already finished stays finished.
- To keep the CP from restarting a host, set `features.host_restarts: false` and `systemctl restart scagent`. Then restart it yourself when `/run/reboot-required` exists.
- Check the updates with `systemctl list-timers 'apt-daily*'` and `/var/log/unattended-upgrades/`.

## Upgrades

The CP sends `POST /v1/agent/upgrade` (README §10.7, §18.1). The agent verifies the release signature with the key compiled into it, downloads only from GitHub or the release host it was installed from, swaps the binary, and rolls back automatically if the new version is not healthy within 60 seconds.

## Removing an agent

- Preferred: the CP calls `POST /v1/agent/decommission` with `{"confirm":"<agent_id>"}` — deletes every stack, the firewall table, the tunnel, secrets and keys — and removes the agent's peer file on the core. Then destroy the VM, or install again with a new setup code.
- Manual cleanup on a VM you keep: `sh install/uninstall.sh` from the installer bundle stops and disables the units and removes the binary, config, Podman/sysctl fragments and **all of `/var/lib/scagent`** (state, keys and container storage). Decommission first so containers and the firewall are gone; the data-disk entry in `/etc/fstab` is left in place.
