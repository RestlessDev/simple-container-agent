#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# vm-test.sh - repeatable local-VM test harness for simple-container-agent.
#
# Runs on a Linux dev host with libvirt + KVM. Creates a throwaway Ubuntu/Debian
# VM (with a second virtio disk for the XFS data volume), snapshots it clean,
# builds the agent on the host, pushes it into the VM and runs the test layers.
#
# Quick start:   ./vm-test.sh preflight && ./vm-test.sh test
# Subcommands:   run `./vm-test.sh help`
set -euo pipefail

SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CODE_DIR="$(cd "$SELF_DIR/.." && pwd)"

# ---- configuration (override through environment) --------------------------
VM_NAME="${VM_NAME:-scagent-dev}"
VM_OS="${VM_OS:-ubuntu2404}"             # ubuntu2404 | debian12
VM_MEM_MB="${VM_MEM_MB:-4096}"
VM_CPUS="${VM_CPUS:-2}"
VM_DISK_GB="${VM_DISK_GB:-20}"
VM_DATA_DISK_GB="${VM_DATA_DISK_GB:-20}"
VM_USER="dev"
LIBVIRT_URI="${LIBVIRT_URI:-qemu:///system}"
LIBVIRT_NET="${LIBVIRT_NET:-default}"
STATE_DIR="${SCA_VM_DIR:-$SELF_DIR/.vm}"
SNAPSHOT="pristine"
SCA_SMOKE_LEVEL="${SCA_SMOKE_LEVEL:-2}"  # 0 boot, 1 agent+API, 2 +registration/tunnel/firewall, 3 +backup/update
KEEP_VM="${KEEP_VM:-0}"                  # 1 = `test` does not destroy the VM afterwards
FAKECP_PORT="${FAKECP_PORT:-9443}"
FAKECP_ADMIN_PORT="${FAKECP_ADMIN_PORT:-9444}"
# Where the VM pulls Docker Hub images from: empty = a cache on this host that
# keeps every image it has fetched once; "none" = Docker Hub itself; or a host
# name such as mirror.gcr.io. Docker Hub stays the fallback in every case.
REGISTRY_MIRROR="${REGISTRY_MIRROR:-}"
REGISTRY_CACHE_PORT="${REGISTRY_CACHE_PORT:-9446}"
REGISTRY_CACHE_NAME="sca-test-registry"  # container and volume; shared by all test VMs
RELEASE_PORT="${RELEASE_PORT:-9445}"     # HTTPS server of release-install
# The operator host CIDR to keep reachable (SSH/API) after the agent's
# fail-closed firewall comes up on registration. On the libvirt default
# network the host is always 192.168.122.1.
HOST_ADMIN_CIDR="${HOST_ADMIN_CIDR:-192.168.122.1/32}"
# Run the agent API in direct (no-wireguard-tunnel) mode by default so the
# harness/host can reach https://$(vm_ip):8443. Set SCA_WIRGUARD=1 to bring
# up the tunnel (API then binds to the tunnel IP only, unreachable from the
# host). SCA_ALLOW_DIRECT overrides both.
SCA_ALLOW_DIRECT="${SCA_ALLOW_DIRECT:-1}"
[ "${SCA_WIRGUARD:-0}" = 1 ] && SCA_ALLOW_DIRECT=0
SCA_ALLOW_DIRECT_ENV=""
[ "$SCA_ALLOW_DIRECT" = 1 ] && SCA_ALLOW_DIRECT_ENV="SCA_ALLOW_DIRECT=1"
# Dev/test CP is self-signed; the agent skips CP TLS verification to match.
SCA_INSECURE_CP="${SCA_INSECURE_CP:-1}"
SCA_INSECURE_CP_ENV=""
[ "$SCA_INSECURE_CP" = 1 ] && SCA_INSECURE_CP_ENV="SCA_INSECURE_CP=1"

case "$VM_OS" in
  ubuntu2404) IMG_URL="https://cloud-images.ubuntu.com/releases/24.04/release/ubuntu-24.04-server-cloudimg-amd64.img" ;;
  debian12)   IMG_URL="https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-generic-amd64.qcow2" ;;
  *) echo "unknown VM_OS=$VM_OS (use ubuntu2404 or debian12)" >&2; exit 2 ;;
esac

BASE_IMG="$STATE_DIR/base-$VM_OS.img"
DISK="$STATE_DIR/$VM_NAME.qcow2"
DATA_DISK="$STATE_DIR/$VM_NAME-data.qcow2"
SEED_ISO="$STATE_DIR/$VM_NAME-seed.iso"
SSH_KEY="$STATE_DIR/id_ed25519"
BIN_DIR="$STATE_DIR/bin"
FAKECP_DIR="$STATE_DIR/fakecp"
FAKECP_PID="$STATE_DIR/fakecp.pid"

log()  { printf '\033[1;34m[vm-test]\033[0m %s\n' "$*" >&2; }
warn() { printf '\033[1;33m[vm-test] WARN:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[vm-test] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

virsh_() { virsh -c "$LIBVIRT_URI" "$@"; }
have()   { command -v "$1" >/dev/null 2>&1; }

# ---- preflight --------------------------------------------------------------
cmd_preflight() {
  local ok=1 tool
  for tool in virsh virt-install qemu-img ssh scp curl go; do
    if have "$tool"; then log "found $tool"; else warn "missing: $tool"; ok=0; fi
  done
  if ! have cloud-localds && ! have genisoimage && ! have xorriso; then
    warn "need one of: cloud-localds (cloud-image-utils), genisoimage, xorriso"; ok=0
  fi
  if [ ! -e /dev/kvm ]; then warn "/dev/kvm missing: enable virtualization in BIOS or nested virt"; ok=0
  elif [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then warn "no access to /dev/kvm: add your user to the 'kvm' group and re-login"; ok=0; fi
  if have virsh; then
    if ! virsh_ list >/dev/null 2>&1; then
      warn "cannot talk to libvirt at $LIBVIRT_URI: add your user to the 'libvirt' group and re-login (sudo systemctl enable --now libvirtd)"; ok=0
    elif ! out=$(virsh_ net-info "$LIBVIRT_NET" 2>/dev/null); then
      warn "libvirt network '$LIBVIRT_NET' not found (virsh net-list --all)"; ok=0
    elif ! case "$out" in *'Active:'*yes*) : ;; *) false ;; esac; then
      log "starting libvirt network $LIBVIRT_NET"; virsh_ net-start "$LIBVIRT_NET" || ok=0
    fi
  fi
  local free_kb; free_kb=$(df -Pk "$SELF_DIR" | awk 'NR==2{print $4}')
  if [ "${free_kb:-0}" -lt $(( (VM_DISK_GB + VM_DATA_DISK_GB) * 1024 * 1024 / 4 )) ]; then
    warn "low free disk space near $SELF_DIR (qcow2 images are sparse but need headroom)"
  fi
  if [ "$ok" = 1 ]; then log "preflight OK"; else
    cat >&2 <<'EOF'
Install hints:
  Debian/Ubuntu: sudo apt install qemu-kvm libvirt-daemon-system virtinst cloud-image-utils openssh-client curl golang
                 sudo usermod -aG libvirt,kvm "$USER"   # then log out and in
  Fedora:        sudo dnf install @virtualization virt-install cloud-utils openssh-clients curl golang
EOF
    return 1
  fi
}

# ---- image / seed -----------------------------------------------------------
cmd_image() {
  mkdir -p "$STATE_DIR"
  if [ -s "$BASE_IMG" ]; then log "base image present: $BASE_IMG"; return; fi
  log "downloading $IMG_URL"
  curl -fL --retry 3 -o "$BASE_IMG.part" "$IMG_URL"
  mv "$BASE_IMG.part" "$BASE_IMG"
}

ensure_key() {
  mkdir -p "$STATE_DIR"
  [ -f "$SSH_KEY" ] || ssh-keygen -q -t ed25519 -N '' -C scagent-dev -f "$SSH_KEY"
}

make_seed() {
  ensure_key
  local ud="$STATE_DIR/user-data" md="$STATE_DIR/meta-data" pub
  pub="$(cat "$SSH_KEY.pub")"
  sed -e "s|@SSH_PUBKEY@|$pub|" -e "s|@HOSTNAME@|$VM_NAME|" "$SELF_DIR/cloud-init/user-data.tpl" > "$ud"
  printf 'instance-id: %s-%s\nlocal-hostname: %s\n' "$VM_NAME" "$(date +%s)" "$VM_NAME" > "$md"
  rm -f "$SEED_ISO"
  if have cloud-localds; then cloud-localds "$SEED_ISO" "$ud" "$md"
  elif have genisoimage; then genisoimage -quiet -output "$SEED_ISO" -volid cidata -joliet -rock "$ud" "$md"
  else xorriso -as mkisofs -quiet -o "$SEED_ISO" -V cidata -J -r "$ud" "$md"; fi
}

vm_exists()  { virsh_ dominfo "$VM_NAME" >/dev/null 2>&1; }
vm_has_ip()  { [ -n "$(vm_ip)" ]; }
vm_off()     { [ "$(virsh_ domstate "$VM_NAME" 2>/dev/null || true)" = "shut off" ]; }
vm_running() { [ "$(virsh_ domstate "$VM_NAME" 2>/dev/null || true)" = running ]; }

# ---- lifecycle --------------------------------------------------------------
cmd_create() {
  cmd_image
  if vm_exists; then log "VM $VM_NAME already defined"; return; fi
  make_seed
  rm -f "$DISK" "$DATA_DISK"
  qemu-img create -q -f qcow2 -F qcow2 -b "$BASE_IMG" "$DISK" "${VM_DISK_GB}G"
  local data_arg=()
  if [ "$VM_DATA_DISK_GB" -gt 0 ]; then
    qemu-img create -q -f qcow2 "$DATA_DISK" "${VM_DATA_DISK_GB}G"
    data_arg=(--disk "path=$DATA_DISK,format=qcow2,bus=virtio,serial=scadata")
  fi
  log "defining VM $VM_NAME ($VM_OS, ${VM_MEM_MB} MB, $VM_CPUS cpus)"
  virt-install --connect "$LIBVIRT_URI" --name "$VM_NAME" \
    --memory "$VM_MEM_MB" --vcpus "$VM_CPUS" --cpu host-passthrough \
    --import --os-variant "${VM_OS/ubuntu2404/ubuntu24.04}" \
    --disk "path=$DISK,format=qcow2,bus=virtio" \
    "${data_arg[@]}" \
    --disk "path=$SEED_ISO,device=cdrom" \
    --network "network=$LIBVIRT_NET,model=virtio" \
    --graphics none --noautoconsole --console none --noreboot 2>&1 | sed 's/^/  /' >&2 || true
  vm_exists || die "virt-install did not create the domain (try: virt-install --osinfo list | grep -i ${VM_OS%%[0-9]*}; set VM_OS_VARIANT?)"
}

vm_ip() {
  local ip
  ip=$(virsh_ domifaddr "$VM_NAME" --source lease 2>/dev/null | awk '/ipv4/ {split($4,a,"/"); print a[1]; exit}')
  [ -n "$ip" ] || ip=$(virsh_ domifaddr "$VM_NAME" --source agent 2>/dev/null | awk '/ipv4/ && $1!="lo" {split($4,a,"/"); print a[1]; exit}')
  printf '%s' "$ip"
}
cmd_ip() { local ip; ip="$(vm_ip)"; [ -n "$ip" ] || die "VM has no IP yet"; echo "$ip"; }

SSH_OPTS=(-o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -o ServerAliveInterval=15)
ssh_vm() { ssh "${SSH_OPTS[@]}" -i "$SSH_KEY" "$VM_USER@$(vm_ip)" "$@"; }
scp_vm() { scp "${SSH_OPTS[@]}" -i "$SSH_KEY" "$@"; }

cmd_ssh() { exec ssh "${SSH_OPTS[@]}" -i "$SSH_KEY" "$VM_USER@$(cmd_ip)" "$@"; }
cmd_scp() { # scp SRC... VM:DEST   (literal "VM:" is replaced with user@ip:)
  local args=() a ip; ip="$(cmd_ip)"
  for a in "$@"; do args+=("${a/#VM:/$VM_USER@$ip:}"); done
  exec scp "${SSH_OPTS[@]}" -i "$SSH_KEY" "${args[@]}"
}

wait_for() { # wait_for SECONDS "description" command...
  local secs="$1" what="$2" i; shift 2
  for ((i = 0; i < secs; i += 3)); do if "$@" >/dev/null 2>&1; then return 0; fi; sleep 3; done
  die "timed out after ${secs}s waiting for $what"
}

cmd_wait() {
  vm_running || virsh_ start "$VM_NAME" >/dev/null
  log "waiting for IP"; wait_for 180 "VM IP address" vm_has_ip
  log "waiting for ssh ($(vm_ip))"; wait_for 180 ssh ssh_vm true
  log "waiting for cloud-init"
  ssh_vm 'sudo cloud-init status --wait' >/dev/null 2>&1 || true
  ssh_vm 'test -e /var/lib/cloud/instance/scagent-dev-ready' || {
    ssh_vm 'sudo tail -n 40 /var/log/cloud-init-output.log' >&2 || true
    die "cloud-init did not finish provisioning (see log above)"; }
}

cmd_snapshot() {
  if virsh_ snapshot-info "$VM_NAME" "$SNAPSHOT" >/dev/null 2>&1; then log "snapshot '$SNAPSHOT' exists"; return; fi
  log "shutting down for a clean offline snapshot"
  virsh_ shutdown "$VM_NAME" >/dev/null 2>&1 || true
  wait_for 120 "shutdown" vm_off
  virsh_ snapshot-create-as "$VM_NAME" "$SNAPSHOT" --description "clean, provisioned" >/dev/null
  log "snapshot '$SNAPSHOT' created"
}

cmd_up() {
  cmd_create
  if virsh_ snapshot-info "$VM_NAME" "$SNAPSHOT" >/dev/null 2>&1; then
    vm_running || virsh_ start "$VM_NAME" >/dev/null
    cmd_wait
  else
    cmd_wait; cmd_snapshot; virsh_ start "$VM_NAME" >/dev/null; cmd_wait
  fi
  log "VM ready at $(vm_ip)"
}

cmd_reset() { # back to the pristine snapshot: repeatable starting point
  vm_exists || die "no VM; run: $0 up"
  virsh_ snapshot-info "$VM_NAME" "$SNAPSHOT" >/dev/null 2>&1 || die "no '$SNAPSHOT' snapshot; run: $0 up"
  # the VM comes back unregistered with the same machine id
  stop_fakecp; rm -f "$FAKECP_DIR/agents.json"
  log "reverting to '$SNAPSHOT'"
  virsh_ destroy "$VM_NAME" >/dev/null 2>&1 || true
  virsh_ snapshot-revert "$VM_NAME" "$SNAPSHOT" >/dev/null
  virsh_ start "$VM_NAME" >/dev/null
  cmd_wait
}

cmd_down() { # destroy VM and its disks; keep base image + keys
  stop_fakecp
  if vm_exists; then
    virsh_ destroy "$VM_NAME" >/dev/null 2>&1 || true
    virsh_ undefine "$VM_NAME" --snapshots-metadata --nvram >/dev/null 2>&1 || virsh_ undefine "$VM_NAME" --snapshots-metadata >/dev/null 2>&1 || true
  fi
  rm -f "$DISK" "$DATA_DISK" "$SEED_ISO"
  log "VM removed"
}
cmd_nuke() { cmd_down; rm -rf "$STATE_DIR"; log "state dir removed"; }

# ---- build / deploy ---------------------------------------------------------
have_go_code() { [ -f "$CODE_DIR/go.mod" ]; }

cmd_build() {
  have_go_code || { warn "no Go module at $CODE_DIR yet (sprint task 01) - skipping build"; return 0; }
  mkdir -p "$BIN_DIR"
  local b
  for b in scagent scactl fakecp scagent-wg; do
    if [ -d "$CODE_DIR/cmd/$b" ]; then
      log "building $b"
      (cd "$CODE_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BIN_DIR/$b" "./cmd/$b")
    fi
  done
  # host-side helper binaries (fakecp/scactl run on the host)
  for b in fakecp scactl; do
    [ -d "$CODE_DIR/cmd/$b" ] && (cd "$CODE_DIR" && go build -trimpath -o "$BIN_DIR/host-$b" "./cmd/$b")
  done
  return 0
}

start_registry_cache() { # prints the cache's host:port; survives resets and `down`
  local host addr image
  command -v podman >/dev/null 2>&1 || return 1
  host="$(host_ip_for_vm)"; addr="$host:$REGISTRY_CACHE_PORT"
  if ! curl -fsS -o /dev/null "http://$addr/v2/" 2>/dev/null; then
    # version 3: older ones drop cached images after 7 days
    for image in docker.io/library/registry:3 mirror.gcr.io/library/registry:3; do
      podman run -d --replace --name "$REGISTRY_CACHE_NAME" -p "$addr:5000" -v "$REGISTRY_CACHE_NAME:/var/lib/registry" \
        -e REGISTRY_PROXY_REMOTEURL=https://registry-1.docker.io -e REGISTRY_PROXY_TTL=0 \
        -e OTEL_TRACES_EXPORTER=none "$image" >"$STATE_DIR/registry-cache.log" 2>&1 && break
    done
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      curl -fsS -o /dev/null "http://$addr/v2/" 2>/dev/null && break
      sleep 1
    done
    curl -fsS -o /dev/null "http://$addr/v2/" 2>/dev/null || return 1
  fi
  echo "$addr"
}
set_registry_mirror() {
  local mirror="$REGISTRY_MIRROR" insecure=false
  [ "$mirror" != none ] || return 0
  if [ -z "$mirror" ]; then
    mirror="$(start_registry_cache)" || { warn "no image cache on this host, the VM pulls from Docker Hub"; return 0; }
    insecure=true
  fi
  log "the VM pulls Docker Hub images through $mirror"
  printf '[[registry]]\nlocation = "docker.io"\n[[registry.mirror]]\nlocation = "%s"\ninsecure = %s\n' "$mirror" "$insecure" |
    ssh_vm 'sudo mkdir -p /etc/containers/registries.conf.d && sudo tee /etc/containers/registries.conf.d/50-sca-test-mirror.conf >/dev/null'
}
cmd_install() { # install the built agent into the VM using the real installer
  [ -x "$BIN_DIR/scagent" ] || { warn "no scagent binary built - skipping install"; return 0; }
  [ -f "$CODE_DIR/install/install.sh" ] || { warn "install/install.sh not written yet (task 42) - skipping install"; return 0; }
  set_registry_mirror
  log "copying binary and installer to VM"
  scp_vm "$BIN_DIR/scagent" "$VM_USER@$(vm_ip):/tmp/scagent"
  ssh_vm 'rm -rf /tmp/sca-install && mkdir -p /tmp/sca-install'
  tar -C "$CODE_DIR/install" -cf - . | ssh_vm 'tar -C /tmp/sca-install -xf -'
  local extra=(--no-register)
  if [ "${SCA_REGISTER:-0}" = 1 ]; then
    # the setup code ('sca1.<base64url JSON>') embeds the CP URL (u), token (t) and pin (p); no --cp needed
    if [ -z "${SCA_SETUP_CODE:-}" ]; then
      start_fakecp || die "fakecp not built (task 41)"
      SCA_SETUP_CODE="$(curl -fsS -X POST "http://127.0.0.1:$FAKECP_ADMIN_PORT/admin/codes" | sed -n 's/.*"code" *: *"\(sca1\.[^"]*\)".*/\1/p')"
      [ -n "$SCA_SETUP_CODE" ] || die "fakecp POST /admin/codes did not return a sca1. setup code"
    fi
    extra=(--setup-code "'$SCA_SETUP_CODE'" --allow-insecure-cp)
  fi
  # recorded in the VM, so that e2e knows how it was installed
  ssh_vm "printf %s '${SCA_FEATURES:-}' | sudo tee /etc/sca-test-features >/dev/null"
  ssh_vm "sudo env SCA_LOCAL_BINARY=/tmp/scagent SCA_DATA_DEVICE=/dev/disk/by-id/virtio-scadata SCA_YES=1 SCA_ADMIN_SSH_CIDRS=\"'${HOST_ADMIN_CIDR}'\" ${SCA_ALLOW_DIRECT_ENV:-} ${SCA_INSECURE_CP_ENV:-} SCA_FEATURES='${SCA_FEATURES:-}' sh /tmp/sca-install/install.sh ${extra[*]}"
}

cmd_release_install() { # install from a dry-run release, as a new VM would: curl | sh over HTTPS
  local version="${1:-0.0.0-dryrun}" rel tls="$STATE_DIR/release-tls" host base srv rc=0
  rel="$CODE_DIR/dist/releases/$version"
  rm -rf "$rel"
  log "building dry-run release $version"
  (cd "$CODE_DIR" && ./hack/relwrap "$version" linux amd64 && ./hack/verify-release.sh "$rel") >"$STATE_DIR/relwrap.log" 2>&1 \
    || die "release build failed, see $STATE_DIR/relwrap.log"
  host="$(host_ip_for_vm)"
  mkdir -p "$tls"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=sca dry run" \
    -addext "subjectAltName=IP:$host" -keyout "$tls/key.pem" -out "$tls/cert.pem" 2>/dev/null
  scp_vm "$tls/cert.pem" "$VM_USER@$(vm_ip):/tmp/sca-dryrun.crt"
  ssh_vm "sudo install -m 0644 /tmp/sca-dryrun.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates >/dev/null 2>&1"
  python3 - "$host" "$RELEASE_PORT" "$rel" "$tls" <<'PY' &
import functools, http.server, ssl, sys
host, port, rel, tls = sys.argv[1:]
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=rel)
srv = http.server.ThreadingHTTPServer((host, int(port)), handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(tls + "/cert.pem", tls + "/key.pem")
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PY
  srv=$!
  trap "kill $srv 2>/dev/null || true" EXIT
  base="https://$host:$RELEASE_PORT"
  set_registry_mirror
  wait_for 15 "release server" curl -fsS --cacert "$tls/cert.pem" -o /dev/null "$base/SHA256SUMS"
  ssh_vm "printf %s '${SCA_FEATURES:-}' | sudo tee /etc/sca-test-features >/dev/null"
  ssh_vm "curl -fsSL $base/install.sh | sudo env SCA_DATA_DEVICE=/dev/disk/by-id/virtio-scadata SCA_ADMIN_SSH_CIDRS='$HOST_ADMIN_CIDR' ${SCA_ALLOW_DIRECT_ENV:-} ${SCA_INSECURE_CP_ENV:-} SCA_FEATURES='${SCA_FEATURES:-}' sh -s -- --release-base $base --yes --no-register" || rc=1
  ssh_vm "scagent version" | grep -F "$version" || { warn "the VM does not run $version"; rc=1; }
  return "$rc"
}

host_ip_for_vm() { # host address on the libvirt network (gateway of the VM)
  ssh_vm "ip -4 route show default | awk '{print \$3; exit}'"
}

# ---- fake control plane on the host ----------------------------------------
start_fakecp() {
  [ -x "$BIN_DIR/host-fakecp" ] || return 1
  stop_fakecp; mkdir -p "$FAKECP_DIR"
  # setsid detaches the fakecp from the harness's process group so it survives
  # independently of the shell that launched it (else the harness teardown
  # reaps it mid-e2e, the agent sees the CP vanish copy "not registered", and
  # every deployment POST fails).
  setsid "$BIN_DIR/host-fakecp" serve --data-dir "$FAKECP_DIR" --listen "0.0.0.0:$FAKECP_PORT" \
     --admin-listen "127.0.0.1:$FAKECP_ADMIN_PORT" --public-url "https://$(host_ip_for_vm):$FAKECP_PORT" --api-sources "${SCA_API_SOURCES:-192.168.122.0/24}" --allow-public >"$STATE_DIR/fakecp.log" 2>&1 &
  echo $! > "$FAKECP_PID"
  wait_for 30 "fakecp admin API" curl -fsS "http://127.0.0.1:$FAKECP_ADMIN_PORT/admin/agents"
  log "fakecp running (pid $(cat "$FAKECP_PID"))"
}
stop_fakecp() {
  if [ -f "$FAKECP_PID" ]; then kill "$(cat "$FAKECP_PID")" 2>/dev/null || true; rm -f "$FAKECP_PID"; fi
}

# ---- test layers ------------------------------------------------------------
cmd_unit() {
  have_go_code || { warn "no Go module yet - skipping unit tests"; return 0; }
  (cd "$CODE_DIR" && go test -race ./...)
}

cmd_integration() { # compile per-package test binaries on the host, run them as root in the VM
  have_go_code || { warn "no Go module yet - skipping integration"; return 0; }
  local pkgs pkg out n=0 rc=0
  # The integration binaries drive rootful podman directly and create
  # scagent-managed containers; the installed agent (if running) would
  # reconcile those away mid-test, so stop it for the layer.
  ssh_vm "sudo systemctl stop scagent 2>/dev/null || true"
  # Provision the podman the way the installer would for production:
  # allow short-name pulls via docker.io (the conformance suite pulls
  # unqualified image names).
  ssh_vm "sudo mkdir -p /etc/containers/registries.conf.d && printf '%s\n' 'unqualified-search-registries = [\"docker.io\"]' | sudo tee /etc/containers/registries.conf.d/91-scagent.conf >/dev/null"
  pkgs=$(cd "$CODE_DIR" && go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}{{end}}' -tags integration ./... 2>/dev/null || true)
  out="$STATE_DIR/itest"; rm -rf "$out"; mkdir -p "$out"
  for pkg in $pkgs; do
    local dir rel bin
    dir=$(cd "$CODE_DIR" && go list -f '{{.Dir}}' "$pkg"); rel="${dir#"$CODE_DIR"/}"
    # only packages that actually contain integration-tagged tests
    grep -lq '^//go:build integration' "$dir"/*_test.go 2>/dev/null || continue
    bin="$out/$(echo "$rel" | tr '/' '_').test"
    (cd "$CODE_DIR" && go test -tags integration -c -o "$bin" "./$rel")
    [ -f "$bin" ] || continue
    n=$((n + 1))
    ssh_vm "rm -rf /tmp/itest/$rel && mkdir -p /tmp/itest/$rel"
    scp_vm "$bin" "$VM_USER@$(vm_ip):/tmp/itest/$rel/pkg.test"
    [ -d "$dir/testdata" ] && tar -C "$dir" -cf - testdata | ssh_vm "tar -C /tmp/itest/$rel -xf -"
    log "integration: $rel"
    ssh_vm "cd /tmp/itest/$rel && sudo ./pkg.test -test.v -test.timeout 10m" || rc=1
  done
  [ "$n" -gt 0 ] || warn "no integration-tagged tests found yet"
  return $rc
}

cmd_e2e() {
  have_go_code || { warn "no Go module yet - skipping e2e"; return 0; }
  [ -d "$CODE_DIR/test/e2e" ] || { warn "no test/e2e yet (task 47) - skipping"; return 0; }
  [ -x "$BIN_DIR/host-fakecp" ] || die "fakecp not built (task 41)"
  local code
  start_fakecp
  export SCA_E2E_VM_IP="$(vm_ip)" SCA_E2E_FAKECP_ADMIN="http://127.0.0.1:$FAKECP_ADMIN_PORT" \
         SCA_E2E_KEYDIR="$FAKECP_DIR" SCA_E2E_LEVEL="$SCA_SMOKE_LEVEL" SCA_E2E_SSH_KEY="$SSH_KEY" \
         SCA_E2E_SSH_USER="$VM_USER" SCA_E2E_HOST_IP="$(host_ip_for_vm)" SCA_E2E_FAKECP_PORT="$FAKECP_PORT" \
         SCA_E2E_FEATURES="$(ssh_vm 'cat /etc/sca-test-features 2>/dev/null' || true)"
  (cd "$CODE_DIR" && go test -tags e2e -count=1 -timeout 120m -run "${E2E_RUN:-.}" -v ./test/e2e/...) || { stop_fakecp; return 1; }
  stop_fakecp
}

cmd_smoke() { # quick scripted check of the running app; tiers by SCA_SMOKE_LEVEL
  # Export so a subshell (bash "$SELF_DIR/smoke.sh") inherits them; without
  # export, smoke.sh sees empty SCA_VM_SCRIPT and STATE_DIR and falls back to
  # wrong relative paths.
  export SCA_VM_SCRIPT="$0" SCA_SMOKE_LEVEL="$SCA_SMOKE_LEVEL" VM_NAME="$VM_NAME" \
    STATE_DIR="$STATE_DIR" FAKECP_ADMIN_PORT="$FAKECP_ADMIN_PORT" FAKECP_PORT="$FAKECP_PORT"
  bash "$SELF_DIR/smoke.sh"
}

cmd_logs() { ssh_vm "sudo journalctl -u scagent -u scagent-firewall --no-pager -n ${1:-200}"; }

cmd_test() { # the full repeatable pipeline: fresh VM state -> everything -> report
  local rc=0 t0=$SECONDS
  cmd_preflight
  cmd_unit
  cmd_build
  cmd_up
  cmd_reset
  cmd_integration || rc=1
  if [ "$rc" = 0 ]; then
    if [ "$SCA_SMOKE_LEVEL" -ge 1 ]; then cmd_install || rc=1; fi
    if [ "$rc" = 0 ]; then cmd_smoke || rc=1; fi
    if [ "$rc" = 0 ]; then cmd_e2e || rc=1; fi
  fi
  if [ "$rc" != 0 ]; then warn "FAILED - VM kept for debugging (./vm-test.sh ssh; ./vm-test.sh logs)";
  elif [ "$KEEP_VM" != 1 ]; then cmd_reset >/dev/null 2>&1 || true; fi
  log "finished in $((SECONDS - t0))s (exit $rc)"
  return $rc
}

cmd_help() {
  cat <<EOF
Usage: $0 <command>

  preflight     check host tools (libvirt, KVM, virt-install, ssh, go)
  image         download the cloud image (cached)
  create        define the VM (no start)
  up            create if needed, boot, provision, take '$SNAPSHOT' snapshot
  reset         revert the VM to the '$SNAPSHOT' snapshot (repeatable clean state)
  wait          wait for IP/ssh/cloud-init
  ip | ssh [cmd] | scp SRC VM:DEST
  build         cross-compile binaries into $BIN_DIR
  install       run install/install.sh in the VM (SCA_REGISTER=1 registers using a sca1. setup code from fakecp POST /admin/codes, or SCA_SETUP_CODE;
                SCA_FEATURES=allow_setuid,image_builds turns on local features)
  release-install [version]
                build a dry-run release, serve it over HTTPS and install the VM from it with curl | sh
  unit          go test -race ./... on the host
  integration   run '-tags integration' tests as root inside the VM
  e2e           run '-tags e2e' tests from the host against the VM (starts fakecp);
                E2E_RUN=<regexp> selects tests, SCA_E2E_NESTED=1 adds the unsupported nested ones
  smoke         scripted checks of the installed agent (SCA_SMOKE_LEVEL=0..3)
  test          preflight+unit+build+up+reset+integration+install+smoke+e2e
  logs          agent journal from the VM
  down          destroy VM and disks (keeps image cache and keys)
  nuke          down + delete $STATE_DIR

Environment: VM_OS=$VM_OS VM_MEM_MB=$VM_MEM_MB VM_CPUS=$VM_CPUS VM_DATA_DISK_GB=$VM_DATA_DISK_GB
             SCA_SMOKE_LEVEL=$SCA_SMOKE_LEVEL KEEP_VM=$KEEP_VM LIBVIRT_URI=$LIBVIRT_URI
EOF
}

main() {
  local c="${1:-help}"; shift || true
  case "$c" in
    preflight|image|create|wait|snapshot|up|reset|ip|ssh|scp|build|install|unit|integration|e2e|smoke|logs|down|nuke|test|help)
      "cmd_$c" "$@" ;;
    release-install) cmd_release_install "$@" ;;
    -h|--help) cmd_help ;;
    *) cmd_help; exit 2 ;;
  esac
}
main "$@"
