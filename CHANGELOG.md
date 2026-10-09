# Changelog

All notable changes to the simple-container-agent are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## Unreleased

### Added
- Sprint 00001: the full agent — secure API server, compose engine, Podman
  client, firewall/WireGuard/quotas, registration and fleet config, backup
  and restore, installer and self-update, control-plane SDK, e2e suite.

## v0.1.0-rc1 - 2026-10-09

### Added
- First release candidate: builds, packages, signs and publishes
  `scagent-<version>-linux-<arch>.tar.gz` (+ `.sig`) plus the
  installer-named `scagent_linux_<arch>.tar.gz` and a unified `SHA256SUMS`
  (release.yml), pushes the `ghcr.io/restlessdev/scagent-wg` sidecar image
  with docker buildx, and generates release notes from this changelog.
- `hack/sign-release`, `hack/relwrap`, `hack/verify-release.sh`; installer
  checksum verification against `SHA256SUMS` (install/lib.sh §binary).
