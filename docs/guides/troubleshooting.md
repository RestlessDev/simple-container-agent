# Troubleshooting Guide

Start with `scagent doctor` on the VM (one line per check: podman, state, identity, registered, nft, wireguard, quota, disk; non-zero exit on any failure) and `journalctl -u scagent`. README §6.6 covers tunnel problems in detail.

## Installation

| Symptom | Cause / fix |
|---|---|
| `refusing to format /dev/… without --yes (stdin is not a TTY)` | A blank data disk was found under cloud-init. Pass `--yes`, or name it with `--data-device`, or `--no-data-disk`. |
| `Podman X is too old (need >= 4.9)` | Use Ubuntu 24.04 (Ubuntu 22.04 and Debian 12 ship an older Podman). |
| `installer bundle checksum verification failed` / `checksum verification failed` | The release location is incomplete or a file was replaced; re-publish the whole `dist/releases/<version>/` directory. |
| `curl: (22) … 404` while fetching `scagent-installer.tar.gz` or a binary | The release location is wrong, the GitHub repository is private, or the tag has no release yet. Use `--release-base` with a self-hosted copy. |
| Locked out of SSH after registration | `SCA_ADMIN_SSH_CIDRS` / `firewall.admin_ssh_cidrs` was empty. Use the provider console, set the key in `/etc/scagent/config.yaml`, `systemctl restart scagent`. |
| `register: … 401` | The setup code is unknown, expired or already used (the CP answers all three identically). Issue a new code; the installer can be re-run. |

## API calls from the CP

| Symptom | Cause / fix |
|---|---|
| TLS handshake fails, or the first read fails | Your client certificate's key is not in `cp.tls_client_spki` / `cp_tls_client_spki`, or you pinned the wrong agent SPKI (compare with `public_keys.tls_spki` from registration). |
| `401 unauthorized` `reason: signature` | Canonical string mismatch (path encoding, query sorting, body bytes) or wrong `X-SCA-Key-Id`. Check against `docs/spec/testvectors/signing.json`. |
| `401` `reason: stale` / `replayed` | Clock off by more than 60 s (run NTP), or a reused nonce on retry. |
| `403 forbidden` | `read-only` key on a mutating call; for `exec`, `details.reason: feature_disabled`. |
| `409 operation_in_progress` | Another operation on the deployment is running (`details.operation_id`); wait for it. |
| `409 backup_in_progress` | One backup at a time per agent. |
| `422 invalid_config` on a fleet push | Signature over different bytes than sent (see `docs/spec/testvectors/fleet_config.json`) or a local safety rail (`details.reason`). |
| `503 not_ready` | Agent starting, or fail-closed (firewall not applied). |

## Deployments

| Symptom | Cause / fix |
|---|---|
| `409 insufficient_capacity` | `details.resource` names memory, cpu, disk, ports or deployments; place elsewhere or stop something (`details.running_deployments`). |
| `409 host_disk_low` | Free disk below `disk.low_free_percent`; a `host.disk_low` event was emitted and unused images pruned. Free space. |
| `422 image_pull_failed` | Wrong image name, missing `registry_auth`, or registry not in `features.registry_allowlist`. |
| `422 post_deploy_failed` | The script failed; output is in the operation result. |
| `state: running` but the app is down | Look at `services_down` and the service's `exit_code`. A service that crashed without a `restart` policy stays down until you start or redeploy it. |

## Host restarts

| Symptom | Cause / fix |
|---|---|
| `host_restart.state` stays `needed` | No `host_restarts` policy with `"enabled": true` in the fleet config, or `features.host_restarts: false` on the host (`409` `reason: not_enabled`). |
| The planned time moved to the next night | An operation or package install was still running 30 minutes after it, the agent was not running then, or the restart failed. `journalctl -u scagent` has the reason. |
| `400` on `PUT /agent/host-restart` | The time is in the past or after `latest_at`. |
| A deployment is in `not_running` after a restart | A service did not come back within 5 minutes. The agent keeps trying: check `services_down`, then the service's logs. |
| Security updates do not install | `systemctl list-timers 'apt-daily*'`, `/var/log/unattended-upgrades/`; `systemctl status unattended-upgrades` shows whether the unit is masked. |

## Backups

| Symptom | Cause / fix |
|---|---|
| Operation fails `backup_verification_failed` | `details.part` names a missing or corrupt part; or the manifest MAC failed (tampering or wrong data key). Do not trust that backup. |
| `422 invalid_sealed_value` on restore/verify | `sealed_key` not sealed to this agent's `enc` key with AAD `<deployment_id>|restore_key` (the **new** id for a restore, the path id for verify). |
| Scheduled backups fail with `no recipients` | Scheduled runs use the target's `recipients` (and `backup.recovery_public_key`); configure at least one. |

## Self-update

If the new binary does not report healthy within 60 seconds the watchdog restores `scagent.prev` and the operation fails with `details.rolled_back`. A signature failure means the release was not signed with the key compiled into the agent (see `docs/releasing.md`).
