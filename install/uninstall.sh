#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# uninstall.sh — remove the simple-container-agent (task 42). Stops and
# disables the units, removes the binary, config and data. Idempotent.

set -eu

sca_self_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=lib.sh
. "$sca_self_dir/lib.sh"

main() {
	[ "$(id -u)" -eq 0 ] || sca_fail "must run as root (use sudo)"

	sca_log "stopping and disabling units"
	systemctl disable --now scagent.service 2>/dev/null || true
	systemctl disable --now scagent-firewall.service 2>/dev/null || true
	systemctl disable --now scagent-update.timer 2>/dev/null || true
	systemctl daemon-reload 2>/dev/null || true

	sca_log "removing unit files"
	rm -f /etc/systemd/system/scagent.service
	rm -f /etc/systemd/system/scagent-firewall.service
	rm -f /etc/systemd/system/scagent-update.timer
	rm -f /etc/systemd/system/scagent-update.service
	rm -rf /etc/systemd/system/scagent.service.d
	systemctl daemon-reload 2>/dev/null || true

	sca_log "removing binary"
	rm -f /usr/local/bin/scagent

	sca_log "removing config and data"
	rm -rf /etc/scagent
	rm -rf /var/lib/scagent
	rm -rf /var/log/scagent
	rm -f /var/lib/scagent.img

	sca_log "removing podman config fragments"
	rm -f /etc/containers/containers.conf.d/scagent.conf
	rm -f /etc/containers/storage.conf.d/scagent.conf
	if [ -f /etc/containers/storage.conf.scagent-orig ]; then
		mv /etc/containers/storage.conf.scagent-orig /etc/containers/storage.conf
	elif grep -q '^# simple-container-agent storage configuration' /etc/containers/storage.conf 2>/dev/null; then
		rm -f /etc/containers/storage.conf
	fi

	sca_log "removing the automatic update settings"
	rm -f /etc/apt/apt.conf.d/60scagent

	sca_log "removing AppArmor profile"
	if [ -f /etc/apparmor.d/scagent-builder ]; then
		apparmor_parser -R /etc/apparmor.d/scagent-builder 2>/dev/null || true
		rm -f /etc/apparmor.d/scagent-builder
	fi

	sca_log "removing sysctl and modules fragments"
	rm -f /etc/sysctl.d/99-scagent.conf
	rm -f /etc/modules-load.d/scagent.conf

	sca_log "uninstall complete"
}

main "$@"
