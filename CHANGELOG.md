# Changelog

All notable changes to the simple-container-agent are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## Unreleased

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

### Fixed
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
