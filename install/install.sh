#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# install.sh — one-command installer for the simple-container-agent
# (task 42). POSIX sh only. Everything runs from functions called on the
# last line, so a truncated `curl | sh` executes nothing.
#
# Two ways to run it:
#   * from an extracted installer bundle (install/install.sh next to
#     lib.sh, etc/ and units/), e.g. `sh install/install.sh --setup-code …`
#   * piped: `curl -fsSL <url>/install.sh | sh -s -- --setup-code …`.
#     Piped, the helper files are not on disk, so the script first
#     downloads the installer bundle (scagent-installer.tar.gz) from the
#     same release location as the agent binary (--release-base /
#     SCA_RELEASE_BASE, else GitHub Releases for --version or latest),
#     verifies it against SHA256SUMS, and re-runs itself from there.
#
# Usage: see `install.sh --help`.

set -eu

# sca_bootstrap downloads, verifies and runs the installer bundle. Only
# --version and --release-base (or their SCA_* env vars) are read here;
# every argument is passed through unchanged.
sca_bootstrap() {
	bs_version=${SCA_VERSION:-}
	bs_base=${SCA_RELEASE_BASE:-}
	bs_prev=
	for bs_arg in "$@"; do
		case "$bs_prev" in
		--version) bs_version=$bs_arg ;;
		--release-base) bs_base=$bs_arg ;;
		esac
		bs_prev=$bs_arg
	done
	if [ -z "$bs_base" ]; then
		bs_gh="https://github.com/RestlessDev/simple-container-agent/releases"
		if [ -z "$bs_version" ] || [ "$bs_version" = "latest" ]; then
			bs_base="$bs_gh/latest/download"
		else
			bs_base="$bs_gh/download/v${bs_version#v}"
		fi
	fi
	case "$bs_base" in
	https://*) : ;;
	*) printf 'scagent: ERROR: release base must be an https:// URL (got %s)\n' "$bs_base" >&2; exit 1 ;;
	esac
	bs_base=${bs_base%/}
	command -v curl >/dev/null 2>&1 || { printf 'scagent: ERROR: curl is required\n' >&2; exit 1; }
	bs_tmp=$(mktemp -d)
	printf 'scagent: fetching installer bundle from %s\n' "$bs_base"
	curl -fsSL -o "$bs_tmp/scagent-installer.tar.gz" "$bs_base/scagent-installer.tar.gz"
	curl -fsSL -o "$bs_tmp/SHA256SUMS" "$bs_base/SHA256SUMS"
	( cd "$bs_tmp" && grep ' scagent-installer.tar.gz$' SHA256SUMS | sha256sum -c - >/dev/null ) || {
		printf 'scagent: ERROR: installer bundle checksum verification failed\n' >&2
		exit 1
	}
	tar -xzf "$bs_tmp/scagent-installer.tar.gz" -C "$bs_tmp"
	[ -f "$bs_tmp/install/lib.sh" ] || { printf 'scagent: ERROR: installer bundle is incomplete\n' >&2; exit 1; }
	# Pin the binary download to the same location the bundle came from.
	SCA_RELEASE_BASE=$bs_base
	export SCA_RELEASE_BASE
	exec sh "$bs_tmp/install/install.sh" "$@"
}

main() {
	sca_parse_flags "$@"
	sca_apply_env
	sca_validate_input

	if [ "$sca_dry_run" -eq 1 ]; then
		sca_dry_run
		return 0
	fi

	sca_preflight
	sca_install_packages
	sca_check_podman_version
	sca_configure_updates
	sca_setup_storage
	sca_configure_podman
	sca_configure_kernel
	sca_install_apparmor
	sca_install_binary
	sca_make_dirs
	sca_render_config
	sca_install_units
	sca_register
	sca_start_services
	sca_run_doctor

	sca_log "installation complete"
}

sca_entry() {
	# Resolve the script's own directory so lib.sh and the templates are
	# found whether the script runs from a checkout or a bundle. When
	# piped into sh there is no such directory: bootstrap instead.
	sca_self_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
	if [ ! -f "$sca_self_dir/lib.sh" ] || [ ! -d "$sca_self_dir/units" ]; then
		sca_bootstrap "$@"
		return
	fi
	# shellcheck source=lib.sh
	. "$sca_self_dir/lib.sh"
	sca_units_dir=$sca_self_dir/units
	sca_etc_dir=$sca_self_dir/etc
	main "$@"
}

sca_entry "$@"
