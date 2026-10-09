#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# smoke.sh - quick scripted checks of the running app in the dev VM.
# Normally invoked through `vm-test.sh smoke` (which exports the variables below).
#
#   level 0  VM basics: ssh, Podman works, nftables, wireguard module, data disk
#   level 1  installed agent: service active, `scagent doctor` has no FAIL, version prints
#   level 2  registration with fakecp, heartbeat, deploy a container, firewall table exists, delete leaves no trace
#   level 3  (reserved) backup/update are exercised by the e2e suite: `vm-test.sh e2e`
#
# Each check prints PASS/FAIL/SKIP; the script exits non-zero if any FAIL.
set -uo pipefail

SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VMT="${SCA_VM_SCRIPT:-$SELF_DIR/vm-test.sh}"
LEVEL="${SCA_SMOKE_LEVEL:-2}"
STATE_DIR="${STATE_DIR:-$SELF_DIR/.vm}"
ADMIN="http://127.0.0.1:${FAKECP_ADMIN_PORT:-9444}"

pass=0; fail=0; skip=0
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$1"; pass=$((pass + 1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$1"; fail=$((fail + 1)); }
skp()  { printf '  \033[33mSKIP\033[0m %s\n' "$1"; skip=$((skip + 1)); }
check() { # check "description" command...   (command runs on the host)
  local d="$1"; shift
  if "$@" >"$STATE_DIR/smoke.last" 2>&1; then ok "$d"; else bad "$d"; sed 's/^/        /' "$STATE_DIR/smoke.last" | tail -n 8; fi
}
vm() { "$VMT" ssh "$@"; }

echo "== level 0: VM basics"
check "ssh works"                       vm true
check "podman runs a container"         vm 'sudo podman run --rm docker.io/library/alpine:3.20 echo hello | grep -q hello'
check "nftables available"              vm 'sudo nft list ruleset >/dev/null'
check "wireguard kernel module"         vm 'sudo modprobe wireguard && sudo ip link add sca-smoke type wireguard && sudo ip link del sca-smoke'
check "data disk visible by serial"     vm 'test -b /dev/disk/by-id/virtio-scadata'
check "cgroup v2"                       vm '[ "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs ]'

if [ "$LEVEL" -ge 1 ]; then
  echo "== level 1: installed agent"
  if vm 'test -x /usr/local/bin/scagent' 2>/dev/null; then
    check "scagent version"             vm '/usr/local/bin/scagent version'
    check "scagent doctor has no FAIL"  vm '! sudo /usr/local/bin/scagent doctor | grep -q "^FAIL"'
    check "data dir on XFS with prjquota" vm 'findmnt -no FSTYPE,OPTIONS /var/lib/scagent | grep -q "^xfs.*\(prjquota\|pquota\)"'
    check "firewall unit enabled"       vm 'systemctl is-enabled scagent-firewall.service'
  else
    skp "scagent not installed (run: vm-test.sh install)"
  fi
fi

if [ "$LEVEL" -ge 2 ]; then
  echo "== level 2: registration and a deployment"
  if [ ! -x "$STATE_DIR/bin/host-fakecp" ] || [ ! -x "$STATE_DIR/bin/host-scactl" ]; then
    skp "fakecp/scactl not built yet (tasks 41)"
  elif ! vm 'test -x /usr/local/bin/scagent' 2>/dev/null; then
    skp "scagent not installed"
  else
    mkdir -p "$STATE_DIR/fakecp"
    HOST_IP="$("$VMT" ssh "ip -4 route show default | awk '{print \$3; exit}'")"
    "$STATE_DIR/bin/host-fakecp" serve --data-dir "$STATE_DIR/fakecp" --listen "0.0.0.0:${FAKECP_PORT:-9443}" \
       --admin-listen "127.0.0.1:${FAKECP_ADMIN_PORT:-9444}" --public-url "https://$HOST_IP:${FAKECP_PORT:-9443}" --api-sources "${SCA_API_SOURCES:-192.168.122.0/24}" --allow-public >"$STATE_DIR/fakecp-smoke.log" 2>&1 &
    CP_PID=$!; trap 'kill $CP_PID 2>/dev/null || true' EXIT
    for _ in $(seq 1 20); do curl -fsS "$ADMIN/admin/agents" >/dev/null 2>&1 && break; sleep 1; done
    CODE="$(curl -fsS -X POST "$ADMIN/admin/codes" | sed -n 's/.*"code" *: *"\(sca1\.[^"]*\)".*/\1/p')"
    if [ -z "$CODE" ]; then bad "obtain sca1. setup code from fakecp (POST /admin/codes -> {\"code\":...})"; else
      check "agent registers with fakecp" vm "sudo env SCA_SETUP_CODE='$CODE' /usr/local/bin/scagent register --allow-insecure-cp && sudo systemctl restart scagent"
      check "agent appears in fakecp"     bash -c "for i in \$(seq 1 30); do curl -fsS $ADMIN/admin/agents | grep -q agent_id && exit 0; sleep 1; done; exit 1"
      check "heartbeat received"          bash -c "for i in \$(seq 1 60); do curl -fsS $ADMIN/admin/agents | grep -q '\"last_seen\": *\"2' && exit 0; sleep 1; done; exit 1"
      check "nft table inet scagent exists" vm 'sudo nft list table inet scagent >/dev/null'
      KEYDIR="$STATE_DIR/fakecp/client"
      VMIP="$("$VMT" ip)"
      PIN="$(curl -fsS "$ADMIN/admin/agents" | sed -n 's/.*"tls_spki" *: *"\(sha256:[^"]*\)".*/\1/p')"
      # scactl expects client.crt/client.key/sign.key in its key-dir; the
      # fake CP's data dir names them cp-* (the same operator identity the
      # agent's API pins via the fleet bundle).
      mkdir -p "$KEYDIR"
      cp -f "$STATE_DIR/fakecp/keys/cp-client.crt" "$KEYDIR/client.crt"
      cp -f "$STATE_DIR/fakecp/keys/cp-client.key" "$KEYDIR/client.key"
      cp -f "$STATE_DIR/fakecp/keys/cp-sign.key" "$KEYDIR/sign.key"
      SC=("$STATE_DIR/bin/host-scactl" --agent "https://$VMIP:8443" --key-dir "$KEYDIR" --agent-pin "$PIN")
      cat >"$STATE_DIR/smoke-compose.yaml" <<'EOF'
services:
  web:
    image: docker.io/library/nginx:alpine
    ports: ["80"]
    mem_limit: 128m
EOF
      check "deploy nginx compose"        "${SC[@]}" deploy -f "$STATE_DIR/smoke-compose.yaml" --id smoke --wait
      check "deployment listed running"   bash -c "\"${SC[0]}\" --agent https://$VMIP:8443 --key-dir $KEYDIR --agent-pin '$PIN' ls | grep -q smoke"
      check "container exists in Podman"  vm 'sudo podman ps --filter label=scagent.deployment=smoke --format "{{.Names}}" | grep -q .'
      check "delete removes everything"   bash -c "\"${SC[0]}\" --agent https://$VMIP:8443 --key-dir $KEYDIR --agent-pin '$PIN' delete smoke --wait && ! ssh -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i $STATE_DIR/id_ed25519 dev@$VMIP 'sudo podman ps -a --filter label=scagent.deployment=smoke -q | grep -q .'"
    fi
    kill "$CP_PID" 2>/dev/null || true
  fi
fi

if [ "$LEVEL" -ge 3 ]; then
  echo "== level 3: run 'vm-test.sh e2e' for backup/restore and self-update scenarios"
fi

echo
echo "smoke: $pass passed, $fail failed, $skip skipped"
[ "$fail" -eq 0 ]
