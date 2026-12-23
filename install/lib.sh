# shellcheck shell=sh
# SPDX-License-Identifier: Apache-2.0
#
# lib.sh — the step functions of the scagent installer (task 42). POSIX
# sh only (no arrays, no [[ ]], no local). Each function is a step and
# has a test in install/test/install_test.sh. Sourced by install.sh.

# --- logging -----------------------------------------------------------

sca_log() { printf 'scagent: %s\n' "$*"; }
sca_warn() { printf 'scagent: WARNING: %s\n' "$*" >&2; }
sca_fail() { printf 'scagent: ERROR: %s\n' "$*" >&2; exit 1; }

# --- flag/env parsing --------------------------------------------------

# The switches of the features: section of config.yaml.tmpl.
sca_known_features="exec allow_setuid nested_containers image_builds host_restarts"

# sca_parse_flags parses the installer's own argv into the SCA_* globals.
# Unknown flags exit 2. Returns the remaining positional args (none).
sca_parse_flags() {
	sca_setup_code=
	sca_cp_url=
	sca_token=
	sca_cp_pin=
	sca_data_device=
	sca_no_data_disk=0
	sca_version=
	sca_release_url=
	sca_yes=0
	sca_allow_old_podman=0
	sca_auto_updates=1
	sca_no_register=0
	sca_dry_run=0
	sca_allow_insecure_cp=0
	sca_features=

	while [ "$#" -gt 0 ]; do
		case "$1" in
		--setup-code)
			[ "$#" -ge 2 ] || sca_usage "flag $1 needs an argument"
			sca_setup_code=$2; shift 2 ;;
		--cp-url)
			[ "$#" -ge 2 ] || sca_usage "flag $1 needs an argument"
			sca_cp_url=$2; shift 2 ;;
		--token)
			[ "$#" -ge 2 ] || sca_usage "flag $1 needs an argument"
			sca_token=$2; shift 2 ;;
		--cp-pin)
			[ "$#" -ge 2 ] || sca_usage "flag $1 needs an argument"
			sca_cp_pin=$2; shift 2 ;;
		--data-device)
			[ "$#" -ge 2 ] || sca_usage "flag $1 needs an argument"
			sca_data_device=$2; shift 2 ;;
		--no-data-disk)
			sca_no_data_disk=1; shift ;;
		--version)
			[ "$#" -ge 2 ] || sca_usage "flag $1 needs an argument"
			sca_version=$2; shift 2 ;;
		--release-base)
			[ "$#" -ge 2 ] || sca_usage "flag $1 needs an argument"
			sca_release_url=$2; shift 2 ;;
		--enable-features)
			[ "$#" -ge 2 ] || sca_usage "flag $1 needs an argument"
			sca_features=$2; shift 2 ;;
		--yes)
			sca_yes=1; shift ;;
		--no-auto-updates)
			sca_auto_updates=0; shift ;;
		--allow-old-podman)
			sca_allow_old_podman=1; shift ;;
		--no-register)
			sca_no_register=1; shift ;;
		--dry-run)
			sca_dry_run=1; shift ;;
		--allow-insecure-cp)
			sca_allow_insecure_cp=1; shift ;;
		-h|--help)
			sca_usage ;;
		-*)
			sca_usage "unknown flag $1" ;;
		*)
			sca_usage "unexpected argument $1" ;;
		esac
	done
}

# sca_usage prints usage and exits 2 (or 0 for --help).
sca_usage() {
	if [ -n "$1" ]; then
		printf 'scagent: %s\n' "$1" >&2
	fi
	cat >&2 <<'EOF'
usage: install.sh [flags]

  --setup-code 'sca1....'   setup code (embeds CP URL, token, pin, labels)
  --cp-url URL --token T [--cp-pin sha256:...]   separate parts
  --data-device DEV         format and mount an XFS data disk
  --no-data-disk            use the root filesystem (no project quota)
  --version V               agent version (default: latest release)
  --release-base URL        download the agent from URL/ instead of GitHub
                            Releases (self-hosted mirror: URL must serve
                            scagent_linux_<arch>.tar.gz and SHA256SUMS)
  --enable-features LIST    turn on local features in a new config.yaml,
                            comma-separated: exec, allow_setuid,
                            nested_containers, image_builds, host_restarts
  --yes                     accept destructive actions without prompting
  --no-auto-updates         do not turn on automatic security updates
  --allow-old-podman        allow Podman < 4.9 (not recommended)
  --no-register             install but do not register
  --dry-run                 print actions and change nothing
  --allow-insecure-cp       dev only: register against a self-signed CP

Environment: SCA_SETUP_CODE, SCA_CP_URL, SCA_TOKEN, SCA_CP_PIN,
SCA_DATA_DEVICE, SCA_VERSION, SCA_RELEASE_BASE, SCA_LOCAL_BINARY, SCA_YES,
SCA_FEATURES (like --enable-features),
SCA_ADMIN_SSH_CIDRS (comma-separated CIDRs allowed to SSH once the
firewall is applied; empty = SSH closed).
EOF
	[ -n "$1" ] && exit 2
	exit 0
}

# sca_apply_env merges the SCA_* environment variables into the flags.
# Explicit flags win over the environment.
sca_apply_env() {
	[ -z "$sca_setup_code" ] && sca_setup_code=${SCA_SETUP_CODE:-}
	[ -z "$sca_cp_url" ] && sca_cp_url=${SCA_CP_URL:-}
	[ -z "$sca_token" ] && sca_token=${SCA_TOKEN:-}
	[ -z "$sca_cp_pin" ] && sca_cp_pin=${SCA_CP_PIN:-}
	[ -z "$sca_data_device" ] && sca_data_device=${SCA_DATA_DEVICE:-}
	[ -z "$sca_version" ] && sca_version=${SCA_VERSION:-}
	[ -z "$sca_release_url" ] && sca_release_url=${SCA_RELEASE_BASE:-}
	[ -z "$sca_features" ] && sca_features=${SCA_FEATURES:-}
	if [ "$sca_yes" -eq 0 ] && [ "${SCA_YES:-0}" = "1" ]; then
		sca_yes=1
	fi
	if [ "${SCA_NO_AUTO_UPDATES:-0}" = "1" ]; then
		sca_auto_updates=0
	fi
	# Never end on a failed test: under `set -e` a non-zero return from
	# this function aborted the whole installer silently whenever
	# SCA_YES was unset.
	return 0
}

# sca_validate_input checks the flag combinations and the setup-code
# format. An argument that does not start with "sca1." is rejected.
sca_validate_input() {
	if [ -n "$sca_setup_code" ] && [ -n "$sca_cp_url" ]; then
		sca_fail "--setup-code and --cp-url/--token are mutually exclusive"
	fi
	if [ -n "$sca_setup_code" ]; then
		case "$sca_setup_code" in
		sca1.*) : ;;
		*) sca_fail "invalid setup code: must start with 'sca1.' (the old short-code format is no longer supported)" ;;
		esac
	fi
	if [ -n "$sca_cp_url" ] && [ -z "$sca_token" ]; then
		sca_fail "--cp-url requires --token"
	fi
	case "$sca_release_url" in
	''|https://*) : ;;
	*) sca_fail "--release-base must be an https:// URL" ;;
	esac
	if [ "$sca_allow_insecure_cp" -eq 1 ] && [ -n "$sca_cp_pin" ]; then
		sca_fail "--allow-insecure-cp is unnecessary when a pin is provided"
	fi
	sca_validate_features
}

# sca_validate_features refuses a feature name the config does not have.
# It leaves the names in sca_features separated by single spaces.
sca_validate_features() {
	set -f # a name is never a file pattern
	# shellcheck disable=SC2046
	set -- $(printf '%s' "$sca_features" | tr ',' ' ')
	set +f
	for f in "$@"; do
		case " $sca_known_features " in
		*" $f "*) : ;;
		*) sca_fail "unknown feature '$f' in --enable-features/SCA_FEATURES (known: $sca_known_features)" ;;
		esac
	done
	sca_features=$*
}

# sca_redact prints a setup code with the token redacted (for --dry-run).
sca_redact() {
	case "$1" in
	sca1.*) printf 'sca1....(redacted)' ;;
	*) printf '%s' "$1" ;;
	esac
}

# --- preflight ---------------------------------------------------------

# sca_preflight checks root, systemd, arch, OS, kernel, cgroup v2, RAM
# and clock. Each check names the fix on failure.
sca_preflight() {
	[ "$(id -u)" -eq 0 ] || sca_fail "must run as root (use sudo)"
	[ -d /run/systemd/system ] || sca_fail "systemd is required (this host does not run systemd as PID 1)"
	case "$(uname -m)" in
	x86_64|aarch64) : ;;
	*) sca_fail "unsupported architecture $(uname -m) (want x86_64 or aarch64)" ;;
	esac
	[ -r /etc/os-release ] || sca_fail "cannot read /etc/os-release"
	# shellcheck disable=SC1091
	. /etc/os-release
	[ -n "$ID" ] || sca_fail "cannot determine OS id from /etc/os-release"
	sca_check_kernel
	sca_check_cgroup
	sca_check_ram
	sca_check_clock
}

# sca_check_kernel verifies the kernel is >= 5.10.
sca_check_kernel() {
	kver=$(uname -r)
	major=$(printf '%s' "$kver" | cut -d. -f1)
	minor=$(printf '%s' "$kver" | cut -d. -f2)
	if [ "$major" -lt 5 ] || { [ "$major" -eq 5 ] && [ "$minor" -lt 10 ]; }; then
		sca_fail "kernel $kver is too old (need >= 5.10 for cgroup v2 and WireGuard)"
	fi
}

# sca_check_cgroup verifies cgroup v2.
sca_check_cgroup() {
	fs=$(stat -fc %T /sys/fs/cgroup 2>/dev/null || true)
	[ "$fs" = "cgroup2fs" ] || sca_fail "cgroup v2 is required (found '$fs'); add systemd.unified_cgroup_hierarchy=1 to the kernel cmdline"
}

# sca_check_ram verifies at least 2 GiB RAM.
sca_check_ram() {
	kb=$(awk '/MemTotal/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)
	[ "$kb" -ge 2097152 ] || sca_fail "at least 2 GiB RAM is required (found $((kb / 1024)) MiB)"
}

# sca_check_clock verifies the clock is sane (not before the build epoch).
sca_check_clock() {
	now=$(date +%s 2>/dev/null || echo 0)
	[ "$now" -ge 1600000000 ] || sca_fail "system clock is not sane (found $(date)); fix with chrony/ntp before registering"
}

# --- packages ----------------------------------------------------------

# sca_install_packages installs the runtime packages. On Ubuntu 22.04 and
# Debian 12 the distro Podman is too old; fail unless --allow-old-podman.
sca_install_packages() {
	# Fresh cloud images often ship without package lists.
	export DEBIAN_FRONTEND=noninteractive
	sca_run apt-get update -q
	sca_apt_install podman nftables wireguard-tools xfsprogs iproute2 curl ca-certificates uidmap
}

# sca_configure_updates turns on automatic security updates. The host is
# never restarted by apt: the agent plans that with the control plane.
sca_configure_updates() {
	if [ "$sca_auto_updates" -eq 0 ]; then
		sca_log "leaving automatic updates as they are (--no-auto-updates)"
		return 0
	fi
	sca_apt_install unattended-upgrades
	sca_run install -m 0644 "$sca_etc_dir/apt-scagent.conf" "${sca_root:-}/etc/apt/apt.conf.d/60scagent"
	sca_run systemctl enable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service ||
		sca_warn "could not enable the automatic update timers; check them with: systemctl list-timers 'apt-daily*'"
}

# sca_apt_install runs apt-get non-interactively.
sca_apt_install() {
	export DEBIAN_FRONTEND=noninteractive
	sca_run apt-get install -y "$@"
}

# sca_check_podman_version verifies Podman >= 4.9, failing on Ubuntu
# 22.04 and Debian 12 unless --allow-old-podman.
sca_check_podman_version() {
	pver=$(sca_podman_version)
	if sca_version_lt "$pver" "4.9"; then
		if [ "$sca_allow_old_podman" -eq 1 ]; then
			sca_warn "Podman $pver is older than 4.9; continuing with --allow-old-podman"
		else
			sca_fail "Podman $pver is too old (need >= 4.9). Use Ubuntu 24.04, install a newer Podman or pass --allow-old-podman"
		fi
	fi
}

# sca_podman_version prints the Podman version, or 0.0.0 if absent.
sca_podman_version() {
	if command -v podman >/dev/null 2>&1; then
		podman --version 2>/dev/null | sed -n 's/.*version \([0-9][0-9.]*\).*/\1/p' | head -1
	else
		printf '0.0.0'
	fi
}

# sca_version_lt returns 0 if a < b (dotted numeric comparison).
sca_version_lt() {
	a=$1; b=$2
	[ "$a" = "$b" ] && return 1
	# shellcheck disable=SC2046
	set -- $(printf '%s\n%s\n' "$a" "$b" | awk -F. '{ for (i=1;i<=NF;i++) printf "%03d%s", $i, (i==NF?"\n":".") }')
	# shellcheck disable=SC3012 # not POSIX, but dash and bash have it
	[ "$1" \< "$2" ]
}

# --- data disk ---------------------------------------------------------

# sca_setup_storage picks and prepares the storage for project quotas:
# an explicit data device, else an auto-detected blank disk, else a
# loopback XFS image, else the root fs with a warning.
sca_setup_storage() {
	if [ "$sca_no_data_disk" -eq 1 ]; then
		sca_warn "using the root filesystem; project quotas are unavailable (disk_quota=false)"
		return 0
	fi
	dev=$sca_data_device
	if [ -z "$dev" ]; then
		dev=$(sca_find_blank_disk)
	fi
	if [ -n "$dev" ]; then
		sca_setup_data_disk "$dev"
		return 0
	fi
	sca_setup_loopback
}

# sca_find_blank_disk finds the single unmounted, empty, non-root disk.
sca_find_blank_disk() {
	root_dev=$(sca_root_device)
	for d in /sys/block/*; do
		name=$(basename "$d")
		case "$name" in
		loop*|ram*|sr*|fd*) continue ;;
		esac
		[ -e "/sys/block/$name/device" ] || continue
		[ "$name" = "$root_dev" ] && continue
		# mounted?
		if grep -q "^/dev/$name " /proc/mounts 2>/dev/null; then
			continue
		fi
		# has a filesystem signature?
		if blkid "/dev/$name" >/dev/null 2>&1; then
			continue
		fi
		printf '/dev/%s\n' "$name"
		return 0
	done
	return 1
}

# sca_root_device returns the device holding the root filesystem.
sca_root_device() {
	root=$(awk '$2 == "/" {print $1}' /proc/mounts | head -1)
	case "$root" in
	/dev/*) basename "$root" ;;
	*) printf '' ;;
	esac
}

# sca_is_block_dev returns 0 if $1 is a block device. A separate function so
# tests can override it (a real block device cannot be created in a sandbox).
sca_is_block_dev() {
	[ -b "$1" ]
}

# sca_setup_data_disk formats (only if blank and confirmed) and mounts an
# XFS data disk at /var/lib/scagent.
sca_setup_data_disk() {
	dev=$1
	sca_is_block_dev "$dev" || sca_fail "data device $dev does not exist"
	# Never the root device.
	root_dev=$(sca_root_device)
	[ "$(basename "$dev")" != "$root_dev" ] || sca_fail "refusing to format the root device $dev"
	# Never mounted (reject if the device itself is already mounted).
	if sca_is_mounted "$dev"; then
		sca_fail "data device $dev is already mounted"
	fi
	# Only format if blank AND confirmed.
	if blkid "$dev" >/dev/null 2>&1; then
		sca_warn "data device $dev already has a filesystem; not formatting"
	else
		sca_confirm_format "$dev"
		sca_run mkfs.xfs -f -L scadata "$dev"
	fi
	sca_mount_data_disk "$dev"
}

# sca_confirm_format requires an explicit flag or --yes before mkfs.
sca_confirm_format() {
	dev=$1
	if [ "$sca_yes" -eq 1 ]; then
		return 0
	fi
	if [ -n "$sca_data_device" ]; then
		# Explicit --data-device implies consent to format a blank disk.
		return 0
	fi
	if [ -t 0 ]; then
		printf 'scagent: about to format %s (%s). Type "yes" to continue: ' "$dev" "$(sca_disk_size "$dev")"
		read -r ans
		[ "$ans" = "yes" ] || sca_fail "aborted"
	else
		sca_fail "refusing to format $dev without --yes (stdin is not a TTY)"
	fi
}

# sca_disk_size prints the size of a device in human terms.
sca_disk_size() {
	sz=$(blockdev --getsize64 "$1" 2>/dev/null || echo 0)
	printf '%d bytes' "$sz"
}

# sca_is_mounted reports 1 if the mountpoint (or device) is already mounted.
sca_is_mounted() {
	grep -q "[[:space:]]$1[[:space:]]" /proc/mounts 2>/dev/null
}

# sca_mount_data_disk mounts the device at /var/lib/scagent by UUID with
# prjquota, and records it in /etc/fstab. Idempotent: if /var/lib/scagent is
# already mounted (e.g. a re-run, possibly by a resolved device name), it
# skips the remount but still verifies prjquota.
sca_mount_data_disk() {
	dev=$1
	uuid=$(blkid -s UUID -o value "$dev")
	[ -n "$uuid" ] || sca_fail "cannot read UUID of $dev"
	mkdir -p "${sca_root:-}/var/lib/scagent"
	if sca_is_mounted /var/lib/scagent; then
		sca_log "data disk already mounted at /var/lib/scagent; skipping"
	else
		sca_run mount -o prjquota "$dev" /var/lib/scagent
	fi
	sca_verify_prjquota /var/lib/scagent
	sca_fstab_add "UUID=$uuid" /var/lib/scagent xfs "defaults,prjquota,nofail" 0 2
}

# sca_setup_loopback creates a sparse loopback XFS image mounted with
# prjquota (guide §5.2 fallback).
sca_setup_loopback() {
	img=${sca_root:-}/var/lib/scagent.img
	size=${SCA_LOOP_SIZE:-4G}
	if [ ! -e "$img" ]; then
		sca_run truncate -s "$size" "$img"
		sca_run mkfs.xfs -f -L scadata "$img"
	fi
	uuid=$(blkid -s UUID -o value "$img")
	mkdir -p "${sca_root:-}/var/lib/scagent"
	if ! grep -q "/var/lib/scagent " /proc/mounts 2>/dev/null; then
		sca_run mount -o loop,prjquota "$img" /var/lib/scagent
	fi
	sca_verify_prjquota /var/lib/scagent
	sca_fstab_add "UUID=$uuid" /var/lib/scagent xfs "defaults,prjquota,nofail" 0 2
}

# sca_verify_prjquota checks that a mount has prjquota (or pquota).
sca_verify_prjquota() {
	opts=$(findmnt -no OPTIONS "$1" 2>/dev/null || true)
	case "$opts" in
	*prjquota*|*pquota*) : ;;
	*) sca_warn "project quota not active on $1 (options: $opts); disk_quota will be false" ;;
	esac
}

# sca_fstab_add adds a line to /etc/fstab if not already present
# (idempotent). The root prefix sca_root (default empty = real root) lets
# tests redirect writes to a sandbox.
sca_fstab_add() {
	spec=$1; mount=$2; fs=$3; opts=$4; dump=$5; pass=$6
	line="$spec $mount $fs $opts $dump $pass"
	fstab=${sca_root:-}/etc/fstab
	if grep -qF "$spec $mount " "$fstab" 2>/dev/null; then
		return 0
	fi
	printf '%s\n' "$line" >> "$fstab"
}

# --- podman config -----------------------------------------------------

# sca_configure_podman writes the containers.conf fragment and the full
# storage.conf, provisions subordinate UID/GID ranges for the container
# user (needed for user-namespace idmapped volume mounts), and enables
# podman.socket.
#
# storage.conf is written whole, not as a storage.conf.d drop-in: Podman
# 4.9 (Ubuntu 24.04) does not read storage.conf.d, and the
# graph root must be under /var/lib/scagent so volumes land on the XFS
# project-quota filesystem. An existing storage.conf that is not ours is
# kept as storage.conf.scagent-orig (uninstall puts it back).
sca_configure_podman() {
	mkdir -p "${sca_root:-}/etc/containers/containers.conf.d"
	sca_render "${sca_root:-}/etc/containers/containers.conf.d/scagent.conf" \
		"$sca_etc_dir/containers.conf.tmpl"
	sca_storage=${sca_root:-}/etc/containers/storage.conf
	if [ -f "$sca_storage" ] && ! grep -q '^# simple-container-agent storage configuration' "$sca_storage" \
		&& [ ! -f "$sca_storage.scagent-orig" ]; then
		cp -p "$sca_storage" "$sca_storage.scagent-orig"
	fi
	sca_render "$sca_storage" "$sca_etc_dir/storage.conf.tmpl"
	# Drop-in written by earlier installers (ignored by Podman 4.9).
	rm -f "${sca_root:-}/etc/containers/storage.conf.d/scagent.conf"
	mkdir -p "${sca_root:-}/var/lib/scagent/containers"
	sca_provision_subid
	sca_run systemctl enable --now podman.socket
}

# sca_provision_subid ensures the 'containers' user exists with a
# subordinate UID/GID range in /etc/subuid and /etc/subgid. The agent runs
# workloads with user-namespace idmapping; without these ranges, podman
# cannot mount a named volume into an idmapped container and container
# creation fails ('wrong fs type, bad option' from the volume mount).
sca_provision_subid() {
	range_start=200000 range_size=65536
	if [ "$sca_dry_run" -eq 1 ]; then
		sca_log "  would provision containers subuid/subgid range"
		return 0
	fi
	if ! id -u containers >/dev/null 2>&1; then
		sca_run useradd -r -M -u 65534 -s /usr/sbin/nologin containers 2>/dev/null || \
			sca_run useradd -r -M -s /usr/sbin/nologin containers
	fi
	# Insert (or refresh) the containers range in subuid/subgid.
	subuid="${sca_root:-}/etc/subuid" subgid="${sca_root:-}/etc/subgid"
	[ -f "$subuid" ] || : > "$subuid"
	[ -f "$subgid" ] || : > "$subgid"
	if ! grep -q "^containers:" "$subuid" 2>/dev/null; then
		printf '%s\n' "containers:$range_start:$range_size" >> "$subuid"
	fi
	if ! grep -q "^containers:" "$subgid" 2>/dev/null; then
		printf '%s\n' "containers:$range_start:$range_size" >> "$subgid"
	fi
	sca_log "provisioned containers subuid/subgid range $range_start:$range_size"
}

# --- kernel/sysctl -----------------------------------------------------

# sca_configure_kernel writes the sysctl and modules-load fragments and
# loads the wireguard, fuse and tun modules.
sca_configure_kernel() {
	mkdir -p "${sca_root:-}/etc/sysctl.d" "${sca_root:-}/etc/modules-load.d"
	sca_render "${sca_root:-}/etc/sysctl.d/99-scagent.conf" "$sca_etc_dir/sysctl-scagent.conf"
	sca_render "${sca_root:-}/etc/modules-load.d/scagent.conf" "$sca_etc_dir/modules-scagent.conf"
	if ! grep -q '^wireguard' /proc/modules 2>/dev/null; then
		modprobe wireguard 2>/dev/null || sca_warn "could not load wireguard module (kernel may have it built in)"
	fi
	for m in fuse tun; do
		modprobe "$m" 2>/dev/null || true
	done
	sysctl -p /etc/sysctl.d/99-scagent.conf >/dev/null 2>&1 || true
}

# sca_install_apparmor installs and loads the AppArmor profile of builder
# services (features.image_builds). Hosts without AppArmor need none.
sca_install_apparmor() {
	[ -d "${sca_root:-}/etc/apparmor.d" ] && command -v apparmor_parser >/dev/null 2>&1 || return 0
	sca_run install -m 0644 "$sca_etc_dir/apparmor-builder" "${sca_root:-}/etc/apparmor.d/scagent-builder"
	sca_run apparmor_parser -r "${sca_root:-}/etc/apparmor.d/scagent-builder" ||
		sca_warn "could not load the scagent-builder AppArmor profile; image builds will be refused"
}

# --- binary ------------------------------------------------------------

# sca_install_binary installs the agent binary, downloading and verifying
# it unless SCA_LOCAL_BINARY is set (dev).
sca_install_binary() {
	if [ -n "${SCA_LOCAL_BINARY:-}" ]; then
		sca_log "using local binary $SCA_LOCAL_BINARY (skipping download)"
		sca_run install -m 0755 "$SCA_LOCAL_BINARY" /usr/local/bin/scagent
		return 0
	fi
	arch=$(uname -m)
	case "$arch" in
	x86_64) arch=amd64 ;;
	aarch64) arch=arm64 ;;
	esac
	base=$(sca_asset_base)
	asset="scagent_linux_${arch}.tar.gz"
	url="$base/$asset"
	sums_url="$base/SHA256SUMS"
	tmp=$(mktemp -d)
	sca_run curl -fsSL -o "$tmp/$asset" "$url"
	sca_run curl -fsSL -o "$tmp/SHA256SUMS" "$sums_url"
	# Verify the checksum before installing.
	# The line for exactly this file: no line fails too.
	( cd "$tmp" && grep "  $asset\$" SHA256SUMS | sha256sum -c - ) || sca_fail "checksum verification failed; aborting before install"
	sca_run tar -xzf "$tmp/$asset" -C "$tmp"
	sca_run install -m 0755 "$tmp/scagent" /usr/local/bin/scagent
	rm -rf "$tmp"
}

# sca_asset_base prints the URL directory holding the release assets:
# --release-base/SCA_RELEASE_BASE when set (a self-hosted mirror), else
# the GitHub release for --version (or the latest release).
sca_asset_base() {
	if [ -n "${sca_release_url:-}" ]; then
		printf '%s' "${sca_release_url%/}"
		return 0
	fi
	gh="https://github.com/RestlessDev/simple-container-agent/releases"
	if [ -z "${sca_version:-}" ] || [ "$sca_version" = "latest" ]; then
		printf '%s/latest/download' "$gh"
	else
		printf '%s/download/v%s' "$gh" "${sca_version#v}"
	fi
}

# --- users/dirs --------------------------------------------------------

# sca_make_dirs creates the agent's directories with the right modes.
sca_make_dirs() {
	mkdir -p "${sca_root:-}/etc/scagent" "${sca_root:-}/var/lib/scagent" "${sca_root:-}/var/log/scagent"
	# The systemd unit's ReadWritePaths (scagent.service) includes the
	# rootful podman volume store, whose path must exist when the mount
	# namespace is set up or systemd refuses to start the unit (exit
	# 226/NAMESPACE). Podman only creates it lazily on first storage
	# use, so the installer must create it (task 47 volume fix).
	mkdir -p "${sca_root:-}/var/lib/containers/storage/volumes"
	chmod 0750 "${sca_root:-}/etc/scagent"
	chmod 0700 "${sca_root:-}/var/lib/scagent"
}

# --- config ------------------------------------------------------------

# sca_render_config writes /etc/scagent/config.yaml from the template,
# only if absent (never overwrite operator edits).
sca_render_config() {
	if [ -e "${sca_root:-}/etc/scagent/config.yaml" ]; then
		sca_log "config.yaml exists; not overwriting"
		[ -z "${sca_features:-}" ] ||
			sca_warn "$sca_features not turned on: edit features: in /etc/scagent/config.yaml, then run: systemctl restart scagent"
		return 0
	fi
	sca_render "${sca_root:-}/etc/scagent/config.yaml" "$sca_etc_dir/config.yaml.tmpl"
	for f in ${sca_features:-}; do
		sca_log "setting features.$f=true"
		sed -i "s|^  $f: false\$|  $f: true|" "${sca_root:-}/etc/scagent/config.yaml"
	done
	# If the operator supplied SCA_ADMIN_SSH_CIDRS, inject it before the
	# firewall is applied so SSH is not dropped on first registration.
	if [ -n "${SCA_ADMIN_SSH_CIDRS:-}" ]; then
		sca_log "setting firewall.admin_ssh_cidrs from SCA_ADMIN_SSH_CIDRS"
		sed -i "s|^  admin_ssh_cidrs: \[\]$|  admin_ssh_cidrs: [$SCA_ADMIN_SSH_CIDRS]|" "${sca_root:-}/etc/scagent/config.yaml"
	fi
	# SCA_ALLOW_DIRECT (1) lets the agent listen on all interfaces (0.0.0.0)
	# instead of the wireguard tunnel IP, so a host-side operator/harness can
	# reach the API without a tunnel peer.
	if [ "${SCA_ALLOW_DIRECT:-0}" = 1 ]; then
		sca_log "setting wireguard.allow_direct=true"
		sed -i 's|^  allow_direct: .*|  allow_direct: true|' "${sca_root:-}/etc/scagent/config.yaml"
	fi
	# SCA_INSECURE_CP (1) skips CP TLS verification, mirroring the
	# --allow-insecure-cp register flag, for the running agent (dev/test).
	if [ "${SCA_INSECURE_CP:-0}" = 1 ]; then
		sca_log "setting cp.insecure=true"
		sed -i 's|^  insecure: false$|  insecure: true|' "${sca_root:-}/etc/scagent/config.yaml"
	fi
}

# sca_render writes src to dst, substituting @VAR@ placeholders.
sca_render() {
	dst=$1; src=$2
	[ -f "$src" ] || sca_fail "template $src not found"
	cp "$src" "$dst"
	chmod 0644 "$dst"
}

# --- units -------------------------------------------------------------

# sca_install_units installs the systemd units and enables the firewall
# and agent services.
sca_install_units() {
	sca_run install -m 0644 "$sca_units_dir/scagent.service" "${sca_root:-}/etc/systemd/system/scagent.service"
	sca_run install -m 0644 "$sca_units_dir/scagent-firewall.service" "${sca_root:-}/etc/systemd/system/scagent-firewall.service"
	sca_run install -m 0644 "$sca_units_dir/scagent-update.service" "${sca_root:-}/etc/systemd/system/scagent-update.service"
	sca_release_dropin
	sca_run systemctl daemon-reload
	sca_run systemctl enable scagent-firewall.service
	sca_run systemctl enable scagent.service
}

# sca_release_dropin lets self-update (POST /v1/agent/upgrade) download
# from the self-hosted release host the agent was installed from: the
# agent only downloads upgrades from GitHub unless SCA_UPDATE_ALLOWED_HOSTS
# names other hosts. Without --release-base nothing is written.
sca_release_dropin() {
	[ -n "${sca_release_url:-}" ] || return 0
	host=$(printf '%s' "$sca_release_url" | sed -e 's#^https://##' -e 's#[/:].*$##')
	[ -n "$host" ] || return 0
	dir=${sca_root:-}/etc/systemd/system/scagent.service.d
	mkdir -p "$dir"
	printf '[Service]\nEnvironment=SCA_UPDATE_ALLOWED_HOSTS=github.com,githubusercontent.com,%s\n' "$host" > "$dir/10-release-host.conf"
	chmod 0644 "$dir/10-release-host.conf"
}

# sca_start_services starts the firewall (which applies the fleet rules)
# then the agent service. The agent's API comes up on the configured
# listen address (direct mode: all interfaces; wireguard mode: tunnel IP).
sca_start_services() {
	sca_run systemctl start scagent-firewall.service
	sca_run systemctl start scagent.service
}

# --- register ----------------------------------------------------------

# sca_register writes the setup code and runs `scagent register` with the
# code passed through the environment (never argv). Skipped if already
# registered or no code given.
sca_register() {
	if [ "$sca_no_register" -eq 1 ]; then
		sca_log "skipping registration (--no-register)"
		return 0
	fi
	if sca_is_registered; then
		sca_log "agent already registered; skipping"
		return 0
	fi
	if [ -z "$sca_setup_code" ] && [ -z "$sca_cp_url" ]; then
		sca_log "no setup code; skipping registration"
		return 0
	fi
	# Write the code to the setup-code file (0600).
	if [ -n "$sca_setup_code" ]; then
		mkdir -p "${sca_root:-}/etc/scagent"
		printf '%s\n' "$sca_setup_code" > "${sca_root:-}/etc/scagent/setup-code"
		chmod 0600 "${sca_root:-}/etc/scagent/setup-code"
	fi
	# Run register with the code through the environment.
	export SCA_SETUP_CODE="$sca_setup_code"
	export SCA_CP_URL="$sca_cp_url"
	export SCA_TOKEN="$sca_token"
	export SCA_CP_PIN="$sca_cp_pin"
	if [ "$sca_allow_insecure_cp" -eq 1 ]; then
		sca_warn "--allow-insecure-cp is set; the CP connection is NOT encrypted (development only)"
		sca_run scagent register --allow-insecure-cp
	else
		sca_run scagent register
	fi
}

# sca_is_registered returns 0 if the agent is already registered.
sca_is_registered() {
	[ -f "${sca_root:-}/var/lib/scagent/state.db" ] && [ -f "${sca_root:-}/var/lib/scagent/keys/sign.key" ]
}

# --- doctor ------------------------------------------------------------

# sca_run_doctor runs `scagent doctor` and exits non-zero on any FAIL.
sca_run_doctor() {
	sca_log "running scagent doctor"
	if scagent doctor; then
		sca_log "doctor: all checks passed"
	else
		sca_fail "doctor reported failures"
	fi
}

# --- dry-run -----------------------------------------------------------

# sca_dry_run prints the actions that would be taken and changes nothing.
sca_dry_run() {
	sca_log "DRY RUN: no changes will be made"
	sca_log "  packages: podman nftables wireguard-tools xfsprogs iproute2 curl ca-certificates uidmap"
	[ "$sca_auto_updates" -eq 0 ] || sca_log "  automatic security updates: unattended-upgrades"
	sca_log "  data device: ${sca_data_device:-auto}"
	sca_log "  version: ${sca_version:-latest}"
	sca_log "  download from: $(sca_asset_base)"
	if [ -n "$sca_setup_code" ]; then
		sca_log "  setup code: $(sca_redact "$sca_setup_code")"
	fi
	sca_log "  install binary to /usr/local/bin/scagent"
	sca_log "  write /etc/scagent/config.yaml"
	[ -z "${sca_features:-}" ] || sca_log "  local features: $sca_features"
	sca_log "  install and enable systemd units"
	sca_log "  register agent"
}

# --- run ---------------------------------------------------------------

# sca_run executes a command, or prints it under --dry-run.
sca_run() {
	if [ "$sca_dry_run" -eq 1 ]; then
		sca_log "  would run: $*"
		return 0
	fi
	"$@"
}
