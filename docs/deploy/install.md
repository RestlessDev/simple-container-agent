# Installing an agent

One command turns a fresh Ubuntu 24.04 VM (amd64 or arm64)
into a registered agent. The installer is idempotent and safe to re-run.
The end-to-end procedure, including the release location, keys and
cloud-init, is in the repository README (*Deploying agents to new VMs*).

## Quick start

```sh
REL=https://releases.example.com/scagent/0.1.0     # or omit --release-base to use GitHub Releases
curl -fsSL "$REL/install.sh" \
  | sudo SCA_ADMIN_SSH_CIDRS='203.0.113.0/24' sh -s -- \
      --release-base "$REL" --yes --setup-code 'sca1.eyJ1IjoiaHR0cHM6Ly9jcC5leGFtcGxlLmNvbSIs...'
```

Piped into `sh`, `install.sh` downloads the installer bundle
(`scagent-installer.tar.gz`) from the release location, verifies it against
`SHA256SUMS`, and re-runs itself from the bundle. From an unpacked bundle
run `sudo sh install/install.sh …` directly. `--yes` allows formatting the
empty data disk the installer detects; `SCA_ADMIN_SSH_CIDRS` keeps SSH
open from those CIDRs once the agent's default-deny firewall is applied
(empty = SSH closed).

The setup code is what the control plane puts in cloud-init user-data (guide
§5.2). It embeds the CP URL, the one-time token, the optional TLS pin, labels,
and the minimum agent version (guide §5.1). The code is a secret: it is written
to `/etc/scagent/setup-code` (mode `0600`) and deleted after registration.

## What the installer does

In order, each step is a function in `install/lib.sh`:

1. **Preflight** — root, systemd, `x86_64`/`aarch64`, OS from `/etc/os-release`,
   kernel ≥ 5.10, cgroup v2, 2 GiB+ RAM, sane clock. Fails with a message
   naming the fix.
2. **Packages** — `apt-get update`, then `podman nftables wireguard-tools xfsprogs iproute2 curl
   ca-certificates uidmap`. Podman ≥ 4.9 is required; on Ubuntu 22.04 and
   Debian 12 the distro Podman is too old, so the installer fails with instructions unless
   `--allow-old-podman` is passed.
   Then automatic security updates: installs `unattended-upgrades`, writes
   `/etc/apt/apt.conf.d/60scagent` and enables the apt timers. apt's own
   automatic restart is off; the agent plans restarts with the control plane
   (guide §18.6). Skipped with `--no-auto-updates`.
3. **Data disk** — formats and mounts an XFS data disk at `/var/lib/scagent`
   with `defaults,prjquota,nofail` in `/etc/fstab` (by UUID, never by
   `/dev/vdX` name). `mkfs.xfs` runs **only** if the device has no filesystem
   signature **and** the operator passed `--data-device` explicitly or
   accepted `--yes`. With no separate disk, falls back to a sparse loopback
   XFS image (`/var/lib/scagent.img`) mounted with `prjquota`. If quotas still
   cannot be provided, the agent starts with `disk_quota=false` and rejects
   deployments that request disk limits.
4. **Podman config** — `/etc/containers/containers.conf.d/scagent.conf`
   (netavark backend, dedicated `10.89.0.0/16` subnet pool) and the whole
   `/etc/containers/storage.conf` (graph root `/var/lib/scagent/containers`,
   so volumes sit on the quota filesystem; Podman 4.9 ignores
   `storage.conf.d`). An existing `storage.conf` is kept as
   `storage.conf.scagent-orig` and put back by `uninstall.sh`. Install on a
   fresh VM: containers created under the old graph root are not migrated.
   Provisions
   the `containers` subordinate UID/GID range for user namespaces; enables
   `podman.socket`.
5. **Kernel/sysctl** — `net.ipv4.ip_forward=1`, loads and persists the
   `wireguard`, `fuse` and `tun` modules (the last two back the nested
   profile, guide §12.5; harmless when it is off), writes
   `/etc/sysctl.d/99-scagent.conf`.
6. **Binary** — downloads `scagent_linux_<arch>.tar.gz` and `SHA256SUMS`
   from the release location (`--release-base`, else the GitHub release for
   `--version` or the latest), verifies the sha256, installs to
   `/usr/local/bin/scagent` (0755). `SCA_LOCAL_BINARY=/path` skips the
   download (development).
7. **Users/dirs** — `/etc/scagent` (0750), `/var/lib/scagent` (0700),
   `/var/log/scagent`. The agent runs as root by design (rootful Podman).
8. **Config** — renders `/etc/scagent/config.yaml` from a template, only if
   absent (never overwrites operator edits). The template lists the gated
   features (`exec`, `allow_setuid`, `nested_containers`,
   `image_builds`), all `false`, and `host_restarts`, which is `true`.
   `--enable-features` (or `SCA_FEATURES`) sets the named ones to `true` in
   the new file. When `config.yaml` already exists the installer leaves it
   alone and warns that the features were not turned on; edit `features:`
   by hand and restart `scagent`. Agents installed before v0.2 lack those
   lines, so add the block.
9. **Units** — installs `scagent.service`, `scagent-firewall.service`
   (re-applies the agent's nftables table at boot before containers start)
   and `scagent-update.service` (upgrade rollback watchdog); with
   `--release-base`, a drop-in that lets self-updates download from that
   host (`SCA_UPDATE_ALLOWED_HOSTS`).
10. **Register** — writes the setup code to `/etc/scagent/setup-code` (0600),
    then runs `scagent register` with the code passed **through the
    environment** (`SCA_SETUP_CODE`), never as an argument. Skipped if already
    registered or no code is given. Then starts the firewall unit and
    `scagent.service`.
11. **Doctor** — runs `scagent doctor`; exits non-zero if any check FAILs.

## Flags

| Flag | Meaning |
|---|---|
| `--setup-code 'sca1....'` | Setup code (embeds CP URL, token, pin, labels). |
| `--cp-url URL --token T [--cp-pin sha256:...]` | The same parts, separately. |
| `--data-device DEV` | Format and mount an XFS data disk. |
| `--no-data-disk` | Use the root filesystem (no project quota). |
| `--version V` | Agent version (default: latest release). |
| `--release-base URL` | HTTPS directory to download the installer bundle and binary from (self-hosted release). |
| `--enable-features LIST` | Turn on local features in a new `config.yaml`, comma-separated: `exec`, `allow_setuid`, `nested_containers`, `image_builds`, `host_restarts`. An unknown name fails before anything changes. The control plane must also set the matching fleet `feature_flags` (guide §12.5). |
| `--yes` | Accept destructive actions without prompting. |
| `--no-auto-updates` | Leave the host's update settings alone (`SCA_NO_AUTO_UPDATES=1`). |
| `--allow-old-podman` | Allow Podman < 4.9 (not recommended). |
| `--no-register` | Install but do not register. |
| `--dry-run` | Print actions and change nothing. |
| `--allow-insecure-cp` | Dev only: register against a self-signed CP. |

Environment equivalents: `SCA_SETUP_CODE`, `SCA_CP_URL`, `SCA_TOKEN`,
`SCA_CP_PIN`, `SCA_DATA_DEVICE`, `SCA_VERSION`, `SCA_RELEASE_BASE`,
`SCA_LOCAL_BINARY`, `SCA_YES`, `SCA_NO_AUTO_UPDATES`, `SCA_FEATURES`. Explicit flags win over
the environment.
Environment only: `SCA_ADMIN_SSH_CIDRS` (comma-separated CIDRs allowed to
SSH; written to `firewall.admin_ssh_cidrs`), `SCA_LOOP_SIZE` (loopback
image size, default `4G`).

## Uninstalling

```sh
sudo sh install/uninstall.sh
```

Removes the systemd units, the binary, the config, the automatic update
settings (`unattended-upgrades` stays installed), and the whole data
directory (state, keys and container storage). Decommission the agent first
(`POST /v1/agent/decommission`).

## Notes

- `--allow-insecure-cp` is for the development harness only and is rejected
  when the setup code carries a TLS pin.
- The setup code and token are secrets: never print them, and never pass
  them on the argv of `scagent register` or any long-lived process.
