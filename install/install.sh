#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# install.sh — one-command installer for the simple-container-agent
# (task 42). POSIX sh only. The whole body is wrapped in main() so a
# truncated `curl | sh` executes nothing (pitfall 2).
#
# Usage: see `install.sh --help`.

set -eu

# Resolve the script's own directory so lib.sh and the templates are
# found whether the script is run from a checkout or from a release
# tarball.
sca_self_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

# shellcheck source=lib.sh
. "$sca_self_dir/lib.sh"

# The units and templates live next to the script.
sca_units_dir=$sca_self_dir/units
sca_etc_dir=$sca_self_dir/etc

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
	sca_setup_storage
	sca_configure_podman
	sca_configure_kernel
	sca_install_binary
	sca_make_dirs
	sca_render_config
	sca_install_units
	sca_register
	sca_start_services
	sca_run_doctor

	sca_log "installation complete"
}

main "$@"
