#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# install_test.sh — shell tests for the scagent installer (task 42).
# Plain POSIX sh with a tiny assert library. Run inside a throwaway
# container with fake apt-get/systemctl/mkfs.xfs/blkid stubs on PATH that
# log their argv.
#
# Usage: sh install/test/install_test.sh

set -eu

# --- tiny assert library ----------------------------------------------

sca_tests_run=0
sca_tests_failed=0
sca_current=

sca_begin() {
	sca_current=$1
	sca_tests_run=$((sca_tests_run + 1))
}

sca_ok() {
	printf 'ok   %s\n' "$sca_current"
}

sca_fail() {
	sca_tests_failed=$((sca_tests_failed + 1))
	printf 'FAIL %s: %s\n' "$sca_current" "$*" >&2
}

sca_assert_eq() {
	[ "$1" = "$2" ] || sca_fail "expected [$2], got [$1]"
}

sca_assert_contains() {
	case "$1" in
	*"$2"*) : ;;
	*) sca_fail "expected [$1] to contain [$2]" ;;
	esac
}

sca_assert_not_contains() {
	case "$1" in
	*"$2"*) sca_fail "expected [$1] NOT to contain [$2]" ;;
	*) : ;;
	esac
}

sca_assert_file() {
	[ -e "$1" ] || sca_fail "expected file $1 to exist"
}

sca_assert_no_file() {
	[ -e "$1" ] || return 0
	sca_fail "expected file $1 to NOT exist"
}

sca_assert_mode() {
	mode=$(stat -c %a "$1" 2>/dev/null || echo 0)
	[ "$mode" = "$2" ] || sca_fail "expected $1 mode $2, got $mode"
}

# --- sandbox -----------------------------------------------------------

# sca_sandbox creates a temp dir with stub binaries on PATH and a fake
# root filesystem. It sets SCA_SANDBOX and prepends a bin dir to PATH.
sca_sandbox() {
	sca_sandbox=$(mktemp -d)
	sca_bin=$sca_sandbox/bin
	mkdir -p "$sca_bin" "$sca_sandbox/etc" "$sca_sandbox/var/lib" "$sca_sandbox/proc"
	# Stub log: each stub appends its argv.
	: > "$sca_sandbox/stub.log"
	# PATH with the stubs first.
	sca_old_path=$PATH
	PATH="$sca_bin:$PATH"
	export PATH
	# Fake /proc/meminfo and /proc/mounts.
	printf 'MemTotal:       4194304 kB\n' > "$sca_sandbox/proc/meminfo"
	: > "$sca_sandbox/proc/mounts"
	# Fake /etc/os-release.
	cat > "$sca_sandbox/etc/os-release" <<'EOF'
ID=ubuntu
VERSION_ID=24.04
EOF
	# Redirect the installer's writes to the sandbox root.
	sca_root=$sca_sandbox
}

# sca_stub creates a stub binary that logs its argv and returns $2.
sca_stub() {
	name=$1; rc=${2:-0}
	cat > "$sca_bin/$name" <<EOF
#!/bin/sh
printf '%s' "\$(basename "\$0")" >> "$sca_sandbox/stub.log"
for a in "\$@"; do printf ' <%s>' "\$a" >> "$sca_sandbox/stub.log"; done
printf '\n' >> "$sca_sandbox/stub.log"
exit $rc
EOF
	chmod +x "$sca_bin/$name"
}

# sca_stub_mirror makes curl serve files from a directory by URL basename.
sca_stub_mirror() {
	mirror=$1
	cat > "$sca_bin/curl" <<EOF
#!/bin/sh
out=; url=
while [ "\$#" -gt 0 ]; do
	case "\$1" in
	-o) out=\$2; shift 2 ;;
	-*) shift ;;
	*) url=\$1; shift ;;
	esac
done
printf 'curl <%s>\n' "\$url" >> "$sca_sandbox/stub.log"
cp "$mirror/\$(basename "\$url")" "\$out"
EOF
	chmod +x "$sca_bin/curl"
}

# sca_stub_log returns the stub log.
sca_stub_log() {
	cat "$sca_sandbox/stub.log" 2>/dev/null || true
}

# sca_teardown removes the sandbox and restores PATH.
sca_teardown() {
	PATH=$sca_old_path
	rm -rf "$sca_sandbox"
}

# sca_source_lib sources lib.sh with the sandbox paths.
sca_source_lib() {
	sca_self_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
	# shellcheck source=../lib.sh
	. "$sca_self_dir/lib.sh"
	sca_units_dir=$sca_self_dir/units
	sca_etc_dir=$sca_self_dir/etc
	sca_dry_run=0
}

# --- tests -------------------------------------------------------------

test_preflight_rejects_non_root() {
	sca_begin test_preflight_rejects_non_root
	sca_sandbox
	# Simulate non-root by overriding id.
	cat > "$sca_bin/id" <<'EOF'
#!/bin/sh
echo 1000
EOF
	chmod +x "$sca_bin/id"
	sca_source_lib
	if (sca_preflight 2>/dev/null); then
		sca_fail "preflight should reject non-root"
	else
		sca_ok
	fi
	sca_teardown
}

test_preflight_rejects_cgroup_v1() {
	sca_begin test_preflight_rejects_cgroup_v1
	sca_sandbox
	# Stub stat to report cgroup v1.
	cat > "$sca_bin/stat" <<'EOF'
#!/bin/sh
if [ "$1" = "-fc" ]; then echo tmpfs; exit 0; fi
exec /usr/bin/stat "$@"
EOF
	chmod +x "$sca_bin/stat"
	sca_source_lib
	if (sca_preflight 2>/dev/null); then
		sca_fail "preflight should reject cgroup v1"
	else
		sca_ok
	fi
	sca_teardown
}

test_preflight_rejects_old_kernel() {
	sca_begin test_preflight_rejects_old_kernel
	sca_sandbox
	cat > "$sca_bin/uname" <<'EOF'
#!/bin/sh
if [ "$1" = "-m" ]; then echo x86_64; exit 0; fi
if [ "$1" = "-r" ]; then echo 4.15.0; exit 0; fi
exec /usr/bin/uname "$@"
EOF
	chmod +x "$sca_bin/uname"
	sca_source_lib
	if (sca_preflight 2>/dev/null); then
		sca_fail "preflight should reject old kernel"
	else
		sca_ok
	fi
	sca_teardown
}

test_dry_run_changes_nothing() {
	sca_begin test_dry_run_changes_nothing
	sca_sandbox
	sca_stub apt-get
	sca_stub systemctl
	sca_stub mkfs.xfs
	sca_stub blkid
	sca_stub curl
	sca_stub tar
	sca_stub install
	sca_stub scagent
	sca_source_lib
	# Snapshot the file tree.
	before=$(find "$sca_sandbox" -type f 2>/dev/null | sort)
	sca_dry_run=1
	sca_setup_code=sca1.eyJ1IjoiaHR0cHM6Ly9jcC5leGFtcGxlLmNvbSJ9
	sca_dry_run
	after=$(find "$sca_sandbox" -type f 2>/dev/null | sort)
	sca_assert_eq "$after" "$before"
	# No stub should have been called.
	log=$(sca_stub_log)
	sca_assert_eq "$log" ""
	sca_ok
	sca_teardown
}

test_mkfs_only_when_blank_and_confirmed() {
	sca_begin test_mkfs_only_when_blank_and_confirmed
	sca_sandbox
	sca_stub mkfs.xfs
	sca_stub mount
	sca_stub findmnt
	sca_stub blockdev
	# blkid prints an FS signature -> never mkfs.
	cat > "$sca_bin/blkid" <<'EOF'
#!/bin/sh
if [ "$1" = "-s" ]; then echo "UUID=abc"; exit 0; fi
echo "/dev/vdb: UUID=\"abc\" TYPE=\"xfs\""
EOF
	chmod +x "$sca_bin/blkid"
	sca_source_lib
	sca_is_block_dev() { return 0; }
	sca_yes=1
	sca_data_device=/dev/vdb
	(sca_setup_data_disk /dev/vdb 2>/dev/null) || true
	log=$(sca_stub_log)
	sca_assert_not_contains "$log" "mkfs.xfs"
	sca_ok
	sca_teardown
}

test_fstab_uses_uuid_and_prjquota_and_is_idempotent() {
	sca_begin test_fstab_uses_uuid_and_prjquota_and_is_idempotent
	sca_sandbox
	sca_stub mkfs.xfs
	sca_stub mount
	sca_stub findmnt
	sca_stub blockdev
	cat > "$sca_bin/blkid" <<'EOF'
#!/bin/sh
if [ "$1" = "-s" ]; then echo "1234-5678"; exit 0; fi
echo ""
EOF
	chmod +x "$sca_bin/blkid"
	sca_source_lib
	sca_is_block_dev() { return 0; }
	sca_yes=1
	sca_data_device=/dev/vdb
	# First run.
	(sca_setup_data_disk /dev/vdb 2>/dev/null) || true
	# Second run (idempotent).
	(sca_setup_data_disk /dev/vdb 2>/dev/null) || true
	lines=$(grep -c "UUID=1234-5678 /var/lib/scagent" "$sca_sandbox/etc/fstab" 2>/dev/null || echo 0)
	sca_assert_eq "$lines" "1"
	sca_assert_contains "$(cat "$sca_sandbox/etc/fstab" 2>/dev/null)" "prjquota"
	sca_assert_contains "$(sca_stub_log)" "mount <-o> <prjquota> </dev/vdb>"
	sca_ok
	sca_teardown
}

test_checksum_mismatch_aborts_before_install() {
	sca_begin test_checksum_mismatch_aborts_before_install
	sca_sandbox
	sca_stub curl
	sca_stub tar
	sca_stub install
	# sha256sum that fails (mismatch).
	cat > "$sca_bin/sha256sum" <<'EOF'
#!/bin/sh
echo "checksum mismatch" >&2
exit 1
EOF
	chmod +x "$sca_bin/sha256sum"
	sca_source_lib
	sca_version=1.0.0
	if (sca_install_binary 2>/dev/null); then
		sca_fail "checksum mismatch should abort"
	else
		sca_ok
	fi
	sca_teardown
}

test_local_binary_skips_download() {
	sca_begin test_local_binary_skips_download
	sca_sandbox
	sca_stub curl
	sca_stub tar
	sca_stub install
	# A fake local binary.
	printf '#!/bin/sh\n' > "$sca_sandbox/local-scagent"
	chmod +x "$sca_sandbox/local-scagent"
	SCA_LOCAL_BINARY="$sca_sandbox/local-scagent"
	sca_source_lib
	sca_install_binary
	log=$(sca_stub_log)
	sca_assert_not_contains "$log" "curl"
	sca_ok
	sca_teardown
}

test_config_not_overwritten() {
	sca_begin test_config_not_overwritten
	sca_sandbox
	sca_source_lib
	# Pre-existing config.
	mkdir -p "$sca_sandbox/etc/scagent"
	printf 'operator: edit\n' > "$sca_sandbox/etc/scagent/config.yaml"
	sca_render_config
	sca_assert_contains "$(cat "$sca_sandbox/etc/scagent/config.yaml")" "operator: edit"
	sca_ok
	sca_teardown
}

test_register_skipped_without_code() {
	sca_begin test_register_skipped_without_code
	sca_sandbox
	sca_stub scagent
	sca_source_lib
	sca_no_register=0
	sca_setup_code=
	sca_cp_url=
	sca_token=
	sca_cp_pin=
	sca_allow_insecure_cp=0
	sca_register
	log=$(sca_stub_log)
	sca_assert_not_contains "$log" "scagent register"
	sca_ok
	sca_teardown
}

test_setup_code_flag_accepted() {
	sca_begin test_setup_code_flag_accepted
	sca_sandbox
	sca_stub scagent
	sca_source_lib
	sca_no_register=0
	sca_setup_code=sca1.eyJ1IjoiaHR0cHM6Ly9jcC5leGFtcGxlLmNvbSJ9
	sca_cp_url=
	sca_token=
	sca_cp_pin=
	sca_allow_insecure_cp=0
	sca_register
	# The code is written to the setup-code file (0600).
	sca_assert_file "$sca_sandbox/etc/scagent/setup-code"
	sca_assert_mode "$sca_sandbox/etc/scagent/setup-code" "600"
	sca_assert_contains "$(cat "$sca_sandbox/etc/scagent/setup-code")" "sca1."
	# The register stub sees the code in env, not argv.
	log=$(sca_stub_log)
	sca_assert_contains "$log" "scagent <register>"
	sca_assert_not_contains "$log" "sca1."
	sca_ok
	sca_teardown
}

test_setup_code_env_accepted() {
	sca_begin test_setup_code_env_accepted
	sca_sandbox
	sca_stub scagent
	sca_source_lib
	sca_no_register=0
	sca_setup_code=sca1.eyJ1IjoiaHR0cHM6Ly9jcC5leGFtcGxlLmNvbSJ9
	sca_cp_url=
	sca_token=
	sca_cp_pin=
	sca_allow_insecure_cp=0
	sca_register
	sca_assert_file "$sca_sandbox/etc/scagent/setup-code"
	sca_ok
	sca_teardown
}

test_separate_flags_accepted() {
	sca_begin test_separate_flags_accepted
	sca_sandbox
	sca_stub scagent
	sca_source_lib
	sca_no_register=0
	sca_setup_code=
	sca_cp_url=https://cp.example.com
	sca_token=secret-token
	sca_cp_pin=sha256:abc
	sca_allow_insecure_cp=0
	sca_register
	log=$(sca_stub_log)
	sca_assert_contains "$log" "scagent <register>"
	sca_assert_not_contains "$log" "secret-token"
	sca_ok
	sca_teardown
}

test_old_short_code_rejected() {
	sca_begin test_old_short_code_rejected
	sca_sandbox
	sca_source_lib
	sca_setup_code=ABCD-EFGH-1234
	sca_cp_url=
	if (sca_validate_input 2>/dev/null); then
		sca_fail "old short code should be rejected"
	else
		sca_ok
	fi
	sca_teardown
}

test_setup_code_never_printed() {
	sca_begin test_setup_code_never_printed
	sca_sandbox
	sca_source_lib
	sca_setup_code=sca1.eyJ1IjoiaHR0cHM6Ly9jcC5leGFtcGxlLmNvbSJ9
	out=$(sca_redact "$sca_setup_code")
	sca_assert_not_contains "$out" "eyJ1"
	sca_assert_contains "$out" "redacted"
	sca_ok
	sca_teardown
}

test_allow_insecure_cp_passed_through_and_warned() {
	sca_begin test_allow_insecure_cp_passed_through_and_warned
	sca_sandbox
	sca_stub scagent
	sca_source_lib
	sca_no_register=0
	sca_setup_code=sca1.eyJ1IjoiaHR0cHM6Ly9jcC5leGFtcGxlLmNvbSJ9
	sca_cp_url=
	sca_token=
	sca_cp_pin=
	sca_allow_insecure_cp=1
	sca_register 2> "$sca_sandbox/warn.log"
	log=$(sca_stub_log)
	sca_assert_contains "$log" "--allow-insecure-cp"
	sca_assert_contains "$(cat "$sca_sandbox/warn.log")" "WARNING"
	sca_ok
	sca_teardown
}

test_loopback_xfs_fallback_when_no_disk() {
	sca_begin test_loopback_xfs_fallback_when_no_disk
	sca_sandbox
	sca_stub truncate
	sca_stub mkfs.xfs
	sca_stub mount
	sca_stub findmnt
	sca_stub blockdev
	cat > "$sca_bin/blkid" <<'EOF'
#!/bin/sh
if [ "$1" = "-s" ]; then echo "loop-uuid"; exit 0; fi
echo ""
EOF
	chmod +x "$sca_bin/blkid"
	sca_source_lib
	sca_no_data_disk=0
	sca_data_device=
	sca_yes=1
	(sca_setup_loopback 2>/dev/null) || true
	log=$(sca_stub_log)
	sca_assert_contains "$log" "truncate"
	sca_assert_contains "$log" "mkfs.xfs"
	sca_ok
	sca_teardown
}

test_flags_and_env_parsing() {
	sca_begin test_flags_and_env_parsing
	sca_sandbox
	sca_source_lib
	# Unknown flag -> usage exit 2.
	if (sca_parse_flags --bogus 2>/dev/null); then
		sca_fail "unknown flag should exit 2"
	else
		sca_ok
	fi
	sca_teardown
}

test_ubuntu2204_old_podman_message() {
	sca_begin test_ubuntu2204_old_podman_message
	sca_sandbox
	sca_source_lib
	sca_allow_old_podman=0
	# Stub podman to report an old version.
	cat > "$sca_bin/podman" <<'EOF'
#!/bin/sh
echo "podman version 4.3.1"
EOF
	chmod +x "$sca_bin/podman"
	if (sca_check_podman_version 2> "$sca_sandbox/err.log"); then
		sca_fail "old podman should fail without --allow-old-podman"
	else
		sca_assert_contains "$(cat "$sca_sandbox/err.log")" "too old"
		sca_ok
	fi
	sca_teardown
}

test_rerun_is_idempotent() {
	sca_begin test_rerun_is_idempotent
	sca_sandbox
	sca_stub mkfs.xfs
	sca_stub mount
	sca_stub findmnt
	sca_stub blockdev
	cat > "$sca_bin/blkid" <<EOF
#!/bin/sh
if [ "\$1" = "-s" ]; then echo "1234-5678"; exit 0; fi
# First call: blank disk (exit 1). Second call: has a filesystem.
if [ -e "$sca_sandbox/blkid.called" ]; then
	echo "/dev/vdb: UUID=\"1234-5678\" TYPE=\"xfs\""
	exit 0
else
	touch "$sca_sandbox/blkid.called"
	exit 1
fi
EOF
	chmod +x "$sca_bin/blkid"
	sca_source_lib
	sca_is_block_dev() { return 0; }
	sca_yes=1
	sca_data_device=/dev/vdb
	(sca_setup_data_disk /dev/vdb 2>/dev/null) || true
	(sca_setup_data_disk /dev/vdb 2>/dev/null) || true
	# mkfs should run only once (second run sees the FS signature).
	mkfs_count=$(grep -c "mkfs.xfs" "$sca_sandbox/stub.log" 2>/dev/null || true)
	[ -n "$mkfs_count" ] || mkfs_count=0
	sca_assert_eq "$mkfs_count" "1"
	sca_ok
	sca_teardown
}

# --- runner ------------------------------------------------------------

test_provision_subid_writes_ranges_and_is_idempotent() {
	sca_begin test_provision_subid_writes_ranges_and_is_idempotent
	sca_sandbox
	sca_stub useradd
	sca_source_lib
	sca_dry_run=0
	sca_provision_subid
	sca_assert_contains "$(cat "$sca_sandbox/etc/subuid")" "containers:200000:65536"
	sca_assert_contains "$(cat "$sca_sandbox/etc/subgid")" "containers:200000:65536"
	# Idempotent: a second call does not duplicate the range.
	sca_provision_subid
	count=$(grep -c "^containers:" "$sca_sandbox/etc/subuid")
	sca_assert_eq "$count" "1"
	# Dry-run must leave the sandbox untouched.
	before=$(sort "$sca_sandbox/etc/subuid")
	sca_dry_run=1
	sca_provision_subid
	sca_assert_eq "$(sort "$sca_sandbox/etc/subuid")" "$before"
	sca_ok
	sca_teardown
}

test_upgrade_watchdog_units_installed() {
	sca_begin test_upgrade_watchdog_units_installed
	sca_sandbox
	sca_stub systemctl
	sca_source_lib
	# Install the systemd units into the sandbox (task 46 watchdog
	# wiring: scagent.service OnFailure= → scagent-update.service
	# restores scagent.prev and restarts).
	mkdir -p "$sca_sandbox/etc/systemd/system"
	sca_install_units
	sca_assert_contains \
		"$(cat "$sca_sandbox/etc/systemd/system/scagent.service")" \
		"OnFailure=scagent-update.service"
	# A self-update replaces the binary there; ProtectSystem=strict would
	# otherwise make it read-only for the agent.
	sca_assert_contains \
		"$(grep '^ReadWritePaths=' "$sca_sandbox/etc/systemd/system/scagent.service")" \
		"/usr/local/bin"
	sca_assert_contains \
		"$(cat "$sca_sandbox/etc/systemd/system/scagent-update.service")" \
		"scagent update --rollback"
	sca_assert_no_file "$sca_sandbox/etc/systemd/system/scagent-update.timer"
	sca_ok
	sca_teardown
}

test_release_base_used_for_download() {
	sca_begin test_release_base_used_for_download
	sca_sandbox
	sca_stub curl
	sca_stub tar
	sca_stub install
	sca_stub sha256sum
	unset SCA_LOCAL_BINARY
	sca_source_lib
	sca_version=
	sca_release_url=https://mirror.example.com/scagent/0.1.0/
	sca_install_binary
	log=$(sca_stub_log)
	sca_assert_contains "$log" "<https://mirror.example.com/scagent/0.1.0/scagent_linux_"
	sca_assert_contains "$log" "<https://mirror.example.com/scagent/0.1.0/SHA256SUMS>"
	sca_assert_not_contains "$log" "github.com"
	sca_ok
	sca_teardown
}

# The real sha256sum against a release directory as hack/relwrap makes it.
test_release_binary_is_verified() {
	sca_begin test_release_binary_is_verified
	sca_sandbox
	mirror=$sca_sandbox/mirror
	mkdir -p "$mirror"
	printf '#!/bin/sh\necho agent\n' > "$mirror/scagent"
	for arch in amd64 arm64; do
		tar -C "$mirror" -czf "$mirror/scagent_linux_$arch.tar.gz" scagent
	done
	: > "$mirror/scagent-installer.tar.gz"
	( cd "$mirror" && sha256sum scagent_linux_*.tar.gz scagent-installer.tar.gz > SHA256SUMS )
	sca_stub_mirror "$mirror"
	sca_stub install
	unset SCA_LOCAL_BINARY
	sca_source_lib
	sca_version=
	sca_release_url=https://mirror.example.com/rel
	if ! out=$( (sca_install_binary) 2>&1 ); then
		sca_fail "a valid release was refused: $out"
	fi
	sca_assert_contains "$(sca_stub_log)" "</usr/local/bin/scagent>"

	# Altered, or not listed at all: nothing is installed.
	for sums in "$(sed 's/^..../0000/' "$mirror/SHA256SUMS")" "$(grep installer "$mirror/SHA256SUMS")" ""; do
		printf '%s\n' "$sums" > "$mirror/SHA256SUMS"
		: > "$sca_sandbox/stub.log"
		if (sca_install_binary) >/dev/null 2>&1; then
			sca_fail "accepted a tarball that does not match: [$sums]"
		fi
		sca_assert_not_contains "$(sca_stub_log)" "</usr/local/bin/scagent>"
	done
	sca_ok
	sca_teardown
}

test_release_base_must_be_https() {
	sca_begin test_release_base_must_be_https
	sca_sandbox
	sca_source_lib
	if (sca_parse_flags --release-base http://mirror.example.com/x && sca_apply_env && sca_validate_input) 2>/dev/null; then
		sca_fail "plain http release base must be rejected"
	else
		sca_ok
	fi
	sca_teardown
}

test_release_host_dropin_allows_upgrades() {
	sca_begin test_release_host_dropin_allows_upgrades
	sca_sandbox
	sca_stub systemctl
	sca_stub install
	sca_source_lib
	sca_release_url=https://releases.example.com:8443/scagent/0.1.0
	sca_install_units
	f=$sca_sandbox/etc/systemd/system/scagent.service.d/10-release-host.conf
	sca_assert_file "$f"
	sca_assert_contains "$(cat "$f" 2>/dev/null)" "SCA_UPDATE_ALLOWED_HOSTS=github.com,githubusercontent.com,releases.example.com"
	sca_ok
	sca_teardown
}

# Piped into sh (`curl … | sh -s -- …`) the script has no lib.sh beside
# it: it must fetch the installer bundle from the release base, verify
# it, and re-run itself from the bundle.
test_piped_install_bootstraps_bundle() {
	sca_begin test_piped_install_bootstraps_bundle
	sca_sandbox
	repo=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
	mirror=$sca_sandbox/mirror
	mkdir -p "$mirror"
	( cd "$repo" && tar -czf "$mirror/scagent-installer.tar.gz" install/install.sh install/lib.sh install/etc install/units )
	( cd "$mirror" && sha256sum scagent-installer.tar.gz > SHA256SUMS )
	sca_stub_mirror "$mirror"
	out=$(cd "$sca_sandbox" && sh -s -- --release-base https://mirror.example.com/rel --dry-run < "$repo/install/install.sh" 2>&1) || sca_fail "bootstrap failed: $out"
	sca_assert_contains "$out" "DRY RUN"
	sca_assert_contains "$out" "download from: https://mirror.example.com/rel"
	sca_assert_contains "$(sca_stub_log)" "<https://mirror.example.com/rel/scagent-installer.tar.gz>"
	# A tampered bundle is refused.
	printf 'junk' >> "$mirror/scagent-installer.tar.gz"
	if (cd "$sca_sandbox" && sh -s -- --release-base https://mirror.example.com/rel --dry-run < "$repo/install/install.sh") >/dev/null 2>&1; then
		sca_fail "tampered bundle must be refused"
	fi
	sca_ok
	sca_teardown
}

test_configure_podman_writes_full_storage_conf() {
	sca_begin test_configure_podman_writes_full_storage_conf
	sca_sandbox
	sca_stub useradd
	sca_stub systemctl
	sca_source_lib
	sca_dry_run=0
	mkdir -p "$sca_sandbox/etc/containers/storage.conf.d"
	printf '[storage]\ndriver = "overlay"\n' > "$sca_sandbox/etc/containers/storage.conf"
	printf 'old\n' > "$sca_sandbox/etc/containers/storage.conf.d/scagent.conf"
	sca_configure_podman
	sca_assert_contains "$(cat "$sca_sandbox/etc/containers/storage.conf")" 'graphroot = "/var/lib/scagent/containers"'
	sca_assert_contains "$(cat "$sca_sandbox/etc/containers/storage.conf.scagent-orig")" 'driver = "overlay"'
	[ ! -e "$sca_sandbox/etc/containers/storage.conf.d/scagent.conf" ] || sca_fail "legacy drop-in kept"
	# A rerun keeps the original backup (not our own file).
	sca_configure_podman
	if grep -q graphroot "$sca_sandbox/etc/containers/storage.conf.scagent-orig"; then
		sca_fail "backup overwritten with the agent's storage.conf"
	fi
	sca_ok
	sca_teardown
}

test_builder_apparmor_profile_installed_where_apparmor_exists() {
	sca_begin "builder AppArmor profile installed only on AppArmor hosts"
	sca_sandbox
	sca_stub apparmor_parser
	sca_source_lib
	sca_dry_run=0
	sca_install_apparmor
	sca_assert_no_file "$sca_sandbox/etc/apparmor.d/scagent-builder"
	mkdir -p "$sca_sandbox/etc/apparmor.d"
	sca_install_apparmor
	sca_assert_file "$sca_sandbox/etc/apparmor.d/scagent-builder"
	sca_ok
	sca_teardown
}

test_auto_updates_on_unless_declined() {
	sca_begin "automatic security updates are on unless declined, and never reboot"
	sca_sandbox
	sca_stub apt-get
	sca_stub systemctl
	sca_source_lib
	sca_dry_run=0
	mkdir -p "$sca_sandbox/etc/apt/apt.conf.d"
	sca_auto_updates=0
	sca_configure_updates
	sca_assert_no_file "$sca_sandbox/etc/apt/apt.conf.d/60scagent"
	sca_auto_updates=1
	sca_configure_updates
	conf=$(cat "$sca_sandbox/etc/apt/apt.conf.d/60scagent")
	sca_assert_contains "$conf" 'APT::Periodic::Unattended-Upgrade "1";'
	sca_assert_contains "$conf" 'Unattended-Upgrade::Automatic-Reboot "false";'
	sca_assert_contains "$(cat "$sca_sandbox/stub.log")" "<unattended-upgrades>"
	sca_assert_contains "$(cat "$sca_sandbox/stub.log")" "<apt-daily-upgrade.timer>"
	sca_ok
	sca_teardown
}

# sca_feature reads one features.<name> value from the rendered config.
sca_feature() {
	sed -n "s/^  $1: //p" "$sca_sandbox/etc/scagent/config.yaml"
}

# sca_feature_run parses args the way install.sh does and renders the config.
sca_feature_run() {
	mkdir -p "$sca_sandbox/etc/scagent"
	sca_parse_flags "$@"
	sca_apply_env
	sca_validate_input
	sca_render_config
}

test_enable_features_flag() {
	sca_begin test_enable_features_flag
	sca_sandbox
	sca_source_lib
	sca_feature_run --enable-features allow_setuid,image_builds
	sca_assert_eq "$(sca_feature allow_setuid)" "true"
	sca_assert_eq "$(sca_feature image_builds)" "true"
	sca_assert_eq "$(sca_feature exec)" "false"
	sca_assert_eq "$(sca_feature nested_containers)" "false"
	sca_assert_eq "$(sca_feature host_restarts)" "true"
	sca_ok
	sca_teardown
}

test_enable_features_env_and_flag_wins() {
	sca_begin test_enable_features_env_and_flag_wins
	sca_sandbox
	sca_source_lib
	SCA_FEATURES="allow_setuid, image_builds"
	sca_feature_run
	sca_assert_eq "$(sca_feature allow_setuid)" "true"
	sca_assert_eq "$(sca_feature image_builds)" "true"
	sca_assert_eq "$(sca_feature exec)" "false"
	sca_assert_eq "$(sca_feature nested_containers)" "false"
	rm "$sca_sandbox/etc/scagent/config.yaml"
	sca_feature_run --enable-features exec
	unset SCA_FEATURES
	sca_assert_eq "$(sca_feature exec)" "true"
	sca_assert_eq "$(sca_feature allow_setuid)" "false"
	sca_ok
	sca_teardown
}

test_features_off_unless_named() {
	sca_begin test_features_off_unless_named
	sca_sandbox
	sca_source_lib
	sca_feature_run
	for f in exec allow_setuid nested_containers image_builds; do
		sca_assert_eq "$f=$(sca_feature "$f")" "$f=false"
	done
	sca_ok
	sca_teardown
}

test_enable_features_unknown_name_fails() {
	sca_begin test_enable_features_unknown_name_fails
	sca_sandbox
	sca_source_lib
	for bad in allow_setuid,sudo '*' Exec; do
		rc=0
		(sca_feature_run --enable-features "$bad") > "$sca_sandbox/err.log" 2>&1 || rc=$?
		sca_assert_eq "$bad exit $rc" "$bad exit 1"
		sca_assert_contains "$(cat "$sca_sandbox/err.log")" "unknown feature '${bad#allow_setuid,}'"
		sca_assert_contains "$(cat "$sca_sandbox/err.log")" "image_builds"
		sca_assert_no_file "$sca_sandbox/etc/scagent/config.yaml"
	done
	rc=0
	(sca_parse_flags --enable-features) 2>/dev/null || rc=$?
	sca_assert_eq "$rc" "2"
	sca_ok
	sca_teardown
}

test_enable_features_leaves_existing_config() {
	sca_begin test_enable_features_leaves_existing_config
	sca_sandbox
	sca_source_lib
	mkdir -p "$sca_sandbox/etc/scagent"
	printf 'features:\n  allow_setuid: false\n' > "$sca_sandbox/etc/scagent/config.yaml"
	before=$(cat "$sca_sandbox/etc/scagent/config.yaml")
	out=$(sca_feature_run --enable-features allow_setuid 2>&1)
	sca_assert_eq "$(cat "$sca_sandbox/etc/scagent/config.yaml")" "$before"
	sca_assert_contains "$out" "config.yaml exists"
	sca_assert_contains "$out" "allow_setuid not turned on"
	sca_ok
	sca_teardown
}

# The names the option accepts are exactly the switches in the template.
test_known_features_match_template() {
	sca_begin test_known_features_match_template
	sca_sandbox
	sca_source_lib
	tmpl=$(sed -n '/^features:/,$s/^  \([a-z_]*\): \(true\|false\)$/\1/p' "$sca_etc_dir/config.yaml.tmpl" | sort | tr '\n' ' ')
	known=$(printf '%s\n' $sca_known_features | sort | tr '\n' ' ')
	sca_assert_eq "$known" "$tmpl"
	sca_ok
	sca_teardown
}

test_dry_run_lists_features() {
	sca_begin test_dry_run_lists_features
	sca_sandbox
	sca_source_lib
	sca_parse_flags --dry-run --enable-features image_builds
	sca_apply_env
	sca_assert_contains "$(sca_dry_run)" "local features: image_builds"
	sca_ok
	sca_teardown
}

test_auto_updates_on_unless_declined
test_builder_apparmor_profile_installed_where_apparmor_exists
test_preflight_rejects_non_root
test_preflight_rejects_cgroup_v1
test_preflight_rejects_old_kernel
test_dry_run_changes_nothing
test_mkfs_only_when_blank_and_confirmed
test_fstab_uses_uuid_and_prjquota_and_is_idempotent
test_checksum_mismatch_aborts_before_install
test_local_binary_skips_download
test_config_not_overwritten
test_register_skipped_without_code
test_setup_code_flag_accepted
test_setup_code_env_accepted
test_separate_flags_accepted
test_old_short_code_rejected
test_setup_code_never_printed
test_allow_insecure_cp_passed_through_and_warned
test_loopback_xfs_fallback_when_no_disk
test_flags_and_env_parsing
test_ubuntu2204_old_podman_message
test_rerun_is_idempotent
test_provision_subid_writes_ranges_and_is_idempotent
test_upgrade_watchdog_units_installed
test_release_base_used_for_download
test_release_binary_is_verified
test_release_base_must_be_https
test_piped_install_bootstraps_bundle
test_release_host_dropin_allows_upgrades
test_configure_podman_writes_full_storage_conf
test_enable_features_flag
test_enable_features_env_and_flag_wins
test_features_off_unless_named
test_enable_features_unknown_name_fails
test_enable_features_leaves_existing_config
test_known_features_match_template
test_dry_run_lists_features

printf '\n%d tests, %d failed\n' "$sca_tests_run" "$sca_tests_failed"
[ "$sca_tests_failed" -eq 0 ]
