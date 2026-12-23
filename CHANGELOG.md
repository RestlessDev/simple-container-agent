# Changelog

All notable changes to the simple-container-agent are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## Unreleased

### Fixed
- `WithPurgeVolumes(false)` of the Go client deleted the volumes it was
  told to keep.
- Backups to S3 stores that return the usual hex ETag failed on every
  single-part upload, the manifest included. Retried uploads were sent
  empty and wrongly signed, and a failed completion passed as a success.
- A webhook event filter that dropped a whole batch crashed the agent, and
  again after every restart.
- After a TLS key rotation the agent kept serving the old certificate.
- `scagent-wg` wrote keys that `wg` refuses and ignored failed commands.
  Existing key files keep working.
- A decommission stopped halfway when its request ended.
- A fleet config that could not be applied left its firewall rules and
  WireGuard peers in place, and a refused first config was never retried.
- Host metrics kept one-minute samples for 24 hours instead of 7 days.
- The deployment list missed entries when filtered by state or when
  deleted deployments filled a page.
- A stop-mode backup reported a stack as restarted when it did not start.
- `scactl` accepts flags after the command.

## v0.2.0 - 2026-12-23

### Added
- `pkg/compose`: the compose parser and policy as a public package
  (`Parse`, `Check`, `Policy`, `ParseError`) importing nothing internal;
  `Policy` gains `BindMounts`/`BindMountPaths`, `AllowPrivileged` (for
  runtimes outside the agent; the agent keeps them at deny),
  `MaxShmBytes` and `DefaultMemoryBytes`.
- Compose `shm_size`, capped by `limits.max_shm_bytes` (default 2 GiB,
  `shm_too_large`) and the service memory limit (`shm_exceeds_memory`).
- `services.<name>.allow_setuid` (no-new-privileges off) behind local
  `features.allow_setuid` + fleet `feature_flags.allow_setuid`
  (`setuid_not_allowed`).
- `services.<name>.profile: "nested"` (Podman inside the container)
  behind local `features.nested_containers` + fleet flag + host
  preflight (`nested_not_allowed`): `SYS_ADMIN` inside the userns,
  `/dev/fuse`, `/dev/net/tun`, `label=disable`, unmasked `/proc/*`,
  `limits.nested_pids_limit`, and a multi-block userns range
  (`nested.idmap_blocks`, default 5) with `SCA_NESTED_SUBID_START/COUNT`.
  Capabilities `nested_containers` and `allow_setuid`; `scagent doctor`
  check; installer loads `fuse` and `tun`.
- `services.<name>.profile: "builder"` (build and push images inside the
  container with Buildah) behind local `features.image_builds` + fleet
  flag + host preflight (`builder_not_allowed`): `SYS_CHROOT`, `SETFCAP`
  and the `scagent-builder` AppArmor profile, which the installer loads.
  Hosts installed earlier need the installer run again. Capability
  `image_builds`; `scagent doctor` check.
- Backup `consistency: hooks`: `services.<name>.backup_hooks`
  (`pre`/`post` argv, `timeout_s`); `hook_warnings` in the result and the
  `backup.completed` event.
- Planned host restarts (guide §18.6): the agent reports when an update
  needs a restart (heartbeat `host_restart`, `host.restart_needed`), plans
  it in the nightly window of the fleet config's `host_restarts` policy
  with 24 h of notice, and `PUT /v1/agent/host-restart` moves it. Running
  operations finish first; `host.restarted` reports whether every
  deployment came back. Off until a policy is sent; local
  `features.host_restarts: false` forbids it. `scactl host-restart`.
- The installer turns on automatic security updates (`--no-auto-updates`
  to decline). Hosts installed earlier need the installer run again.
- Installer `--enable-features LIST` / `SCA_FEATURES`: turns on local
  features (`allow_setuid`, `image_builds`, …) in a new `config.yaml`.
- `service.oom` events: a container the kernel killed for memory is
  reported after its `service.died`, also when Podman restarts it at once.
  The agent reads the kernel log for this, which needs the new
  `scagent.service` (`CAP_SYSLOG`): run the installer again on hosts
  installed earlier.
- `hack/verify-release.sh --signed`, `hack/release-notes` and
  `dev/vm-test.sh release-install` (install a VM from a dry-run release).
- `services_down` on deployments and `deployments.degraded` in the
  heartbeat: services that should be running and are not.
- `409 insufficient_capacity` with `resource: "idmap"`; `409 conflict`
  `reason: "idmap_range"` when a nested profile cannot widen in place.

### Fixed
- The installer refused every agent it downloaded ("no file was
  verified"), so installing from a release never worked.
- Deleting a deployment removed its image while another deployment was
  being created from it, which failed that create.
- `service.died` said `oom_killed: false` for OOM-killed containers on
  Ubuntu 24.04. The `oom_killed` field of deployment status and metrics
  still comes from Podman and can stay `false` there.
- Webhook events for containers carry `data.container_id`, as documented.
- `hack/relwrap` printed the upgrade signature without its base64 padding,
  so agents refused it, and ignored a failed signature. The release
  workflow no longer publishes unsigned tarballs, finds its notes, and
  can build the `scagent-wg` image.
- Built with Go 1.26.12, which fixes 47 known vulnerabilities of Go 1.25.0.
- Debian 12 is no longer listed as supported: its Podman (4.3) is too old
  and the installer refuses it.
- The container log limit never reached Podman, so logs grew without end.
  It applies to containers created from now on.
- Containers without a `restart` policy stayed down after a host restart
  while their deployment said `running`. What was running comes back.
- The reconciler always saw exit code 0, so `restart: on-failure`
  containers were not restarted after a crash.
- Old events, finished operations and idempotency keys were never deleted
  from the state database.
- `capabilities.disk_quota` reported `true` without project quotas.
- `feature_flags.exec: false` in fleet config did not turn exec off.
- Backup manifests carried the long version string as `agent_version`.
- Restore refused a volume that contained an absolute symlink, or a
  relative one pointing out of the volume. Symlinks are restored as they
  were, with their owner.
- Self-update could not work with the shipped unit: `/usr/local/bin` was
  read-only for the agent, the new binary was renamed across mounts, the
  upgrade waited for its own operation, and its journal was lost on
  restart. Existing installs need the new `scagent.service` once.
- The upgrade watchdog rolls back only an unconfirmed upgrade. It would
  have restored `scagent.prev` on any agent crash after a good one.
- Failed upgrades log their cause, and the agent resumes reconciling.
- Operations interrupted by an agent restart are marked failed
  (`details.interrupted`) instead of staying `running`, and only a
  running upgrade blocks a new one.

## v0.1 (unreleased candidate)

### Added
- Sprint 00001: the full agent — secure API server, compose engine, Podman
  client, firewall/WireGuard/quotas, registration and fleet config, backup
  and restore, installer and self-update, control-plane SDK, e2e suite.
- Installer: `curl … | sh` bootstraps from the release's
  `scagent-installer.tar.gz` (verified against `SHA256SUMS`);
  `--release-base`/`SCA_RELEASE_BASE` for self-hosted releases (also
  allowed as a self-update download host); releases ship `install.sh` and
  the installer bundle.
- Backups: `DELETE /v1/backups/{backup_id}` (and the deployment-scoped
  form), scheduled backups with retention, `backup.completed`/`failed`
  events, fleet-config `backup_targets`, `backup_in_progress`, local
  `backup.*` config (recovery key, staging dir, bandwidth, insecure
  endpoint).
- Events: `deployment.created`, `service.started`, `service.died`,
  `service.unhealthy`, `host.disk_low` (with image pruning).
- `docs/spec/testvectors/` generated from the agent's code.
- Disk quotas enforced on Podman's real volume directories: per-volume
  `quota_bytes` and a shared stack `disk_quota_bytes`; `PATCH` resizes
  volume quotas; `quota.exceeded` events.
- `disk.pressure_policy: stop_largest` stops the running deployment using
  the most disk on entering critical pressure.
- `features.persist_secrets: false` keeps the at-rest key in `/run/scagent`
  (secrets survive restarts, not reboots; `409 conflict` with
  `details.reason: secrets_not_held` until the CP re-sends them).
- Heartbeats measure `clock_skew_ms` from the CP's `Date` header and carry
  `health`, `degraded_reasons`, `uptime_s` and the running count; health is
  `degraded` below the fleet's `min_agent_version` or with clock skew > 30 s.

### Fixed
- Installer wrote `storage.conf.d/scagent.conf`, which Podman 4.9 ignores,
  so volumes landed outside the quota filesystem; it now writes
  `/etc/containers/storage.conf`.
- Volume and secret names containing `-` were truncated (`pg-data` became
  `data`) in backups, restore and the delete report.
- `PUT` adding a volume or network to the compose file did not create it
  (Podman auto-created an unlabeled volume the agent could not back up).
- Version strings: `v0.1.0` builds compared wrongly against minimum
  versions; the wire `version` is now the bare `0.1.0` (`/agent/info`,
  registration, heartbeats), and `uptime_s` is process uptime.
- Quota usage parsed the soft-limit column of `xfs_quota report`.
- Installer exited silently when `SCA_YES` was unset; no `apt-get update`.
- Restore: production engine lacked the agent encryption key (every restore
  failed resealing secrets); deployments with post-deploy hooks failed;
  `start` defaulted to false; restored volumes lost owner/mode/quota;
  reconciler could interfere mid-restore; integrity failures surfaced as
  `internal`.
- Backup staging no longer uploads the whole system temp dir; object keys
  and stream ids follow guide §16.2.
- `GET /v1/deployments/{id}` and logs for unknown deployments answer 404;
  deployment responses include redacted `env` and `backup`.

## v0.1.0-rc1 - 2026-10-09

### Added
- First release candidate: builds, packages, signs and publishes
  `scagent-<version>-linux-<arch>.tar.gz` (+ `.sig`) plus the
  installer-named `scagent_linux_<arch>.tar.gz` and a unified `SHA256SUMS`
  (release.yml), pushes the `ghcr.io/restlessdev/scagent-wg` sidecar image
  with docker buildx, and generates release notes from this changelog.
- `hack/sign-release`, `hack/relwrap`, `hack/verify-release.sh`; installer
  checksum verification against `SHA256SUMS` (install/lib.sh §binary).
