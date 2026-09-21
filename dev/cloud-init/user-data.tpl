#cloud-config
# Rendered by vm-test.sh (placeholders: @SSH_PUBKEY@, @HOSTNAME@)
hostname: @HOSTNAME@
manage_etc_hosts: true
users:
  - name: dev
    groups: [sudo]
    shell: /bin/bash
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    lock_passwd: true
    ssh_authorized_keys:
      - @SSH_PUBKEY@
ssh_pwauth: false
package_update: true
packages:
  - podman
  - nftables
  - wireguard-tools
  - xfsprogs
  - iproute2
  - curl
  - ca-certificates
  - uidmap
  - jq
  - netcat-openbsd
  - golang-go
write_files:
  # keep the throwaway VM quiet and deterministic: no background apt activity
  - path: /etc/apt/apt.conf.d/99-scagent-dev
    content: |
      APT::Periodic::Update-Package-Lists "0";
      APT::Periodic::Unattended-Upgrade "0";
runcmd:
  - [ systemctl, disable, --now, apt-daily.timer, apt-daily-upgrade.timer ]
  - [ systemctl, mask, unattended-upgrades.service ]
  - [ modprobe, wireguard ]
  - [ systemctl, enable, --now, podman.socket ]
  - [ sh, -c, "mkdir -p /var/lib/scagent && touch /var/lib/cloud/instance/scagent-dev-ready" ]
final_message: "scagent dev VM ready after $UPTIME seconds"
