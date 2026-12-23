#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# verify-release: verify a staged release directory (task 46 Part B) —
# the artifact set that release.yml uploads to a GitHub Release.
#
# usage:
#   verify-release [--signed] <release-dir>     # dist/releases/<version>
#
# Checks:
#   1. every scagent_linux_<arch>.tar.gz has a SHA256SUMS line that
#      `sha256sum -c` accepts (exact "<hex>  <name>" two-space format);
#   2. every <versioned>.tar.gz.sig present verifies against the embedded
#      release public key for that exact version+tarball (go run
#      sign-release verify). With --signed every versioned tarball must
#      have one; releases to publish need this.
# Exits non-zero on the first failure so CI can gate on it.
set -eu

signed=0
if [ "${1:-}" = --signed ]; then signed=1; shift; fi
dir="${1:?usage: verify-release [--signed] <release-dir>}"
[ -d "$dir" ] || { echo "verify-release: no such dir: $dir" >&2; exit 1; }

root="$(cd "$(dirname "$0")/.." && pwd)"
version="$(basename "$dir")"

echo "[-] verifying release ${version} in ${dir}"
tarballs=$(find "$dir" -maxdepth 1 -name 'scagent_linux_*.tar.gz')
[ -n "$tarballs" ] || { echo "verify-release: no scagent_linux_*.tar.gz in $dir" >&2; exit 1; }

# 1. SHA256SUMS must exist and must checksum every installer-named tarball.
sums="$dir/SHA256SUMS"
[ -f "$sums" ] || { echo "verify-release: missing $sums" >&2; exit 1; }
( cd "$dir" && sha256sum -c --ignore-missing SHA256SUMS ) || exit 1
# and every scagent_linux_* tarball must be covered (ignore-missing hides that).
for t in $tarballs; do
	name="$(basename "$t")"
	grep -q "  ${name}\$" "$sums" || { echo "verify-release: $name missing from SHA256SUMS" >&2; exit 1; }
done

# 2. Verify every versioned tarball's signature with the embedded key.
if [ "$signed" = 1 ]; then
	for t in $tarballs; do
		arch="${t##*/scagent_linux_}"
		sig="$dir/scagent-${version}-linux-${arch}.sig"
		[ -f "$sig" ] || { echo "verify-release: not signed: missing $sig" >&2; exit 1; }
	done
fi
for sig in "$dir"/scagent-*.tar.gz.sig; do
	[ -f "$sig" ] || continue
	tarball="${sig%.sig}"
	[ -f "$tarball" ] || { echo "verify-release: $sig has no tarball" >&2; exit 1; }
	( cd "$root" && go run ./hack/sign-release verify "$version" "$tarball" "$sig" )
done

echo "[-] release ${version} verified OK"
