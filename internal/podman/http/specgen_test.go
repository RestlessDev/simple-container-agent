// SPDX-License-Identifier: Apache-2.0

package http

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
)

// goldenSpec marshals the generator output with sorted keys (json.Marshal
// sorts map keys) and pins it with testutil.Golden.
func goldenSpec(t *testing.T, name string, s podman.ContainerSpec) {
	t.Helper()
	b, err := json.MarshalIndent(buildSpecGenerator(s), "", "  ")
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	b = append(b, '\n')
	testutil.Golden(t, name, b)
}

func TestBuildSpecGenerator_Minimal(t *testing.T) {
	goldenSpec(t, "specgen_minimal", podman.ContainerSpec{
		Name:  "web",
		Image: "alpine:3.20",
	})
}

func TestBuildSpecGenerator_Full(t *testing.T) {
	goldenSpec(t, "specgen_full", podman.ContainerSpec{
		Name:           "web",
		Image:          "alpine:3.20",
		Command:        []string{"sleep", "infinity"},
		Entrypoint:     []string{"/bin/sh", "-c"},
		Env:            map[string]string{"FOO": "bar", "BAZ": "qux"},
		Labels:         map[string]string{"app": "web", "tier": "x"},
		StopSignal:     "SIGTERM",
		StopTimeoutSec: 15,
		RestartPolicy:  "on-failure",
		RestartRetries: 3,
		Networks:       []podman.NetAttach{{Name: "sca-net", Aliases: []string{"web", "www"}}},
		Ports: []podman.PortPublish{
			{HostIP: "0.0.0.0", HostPort: 8080, ContainerPort: 80, Protocol: "tcp"},
		},
		Mounts: []podman.Mount{
			{Type: "volume", Source: "data", Target: "/data", ReadOnly: true},
			{Type: "tmpfs", Target: "/tmp", Options: []string{"size=64m"}},
			{Type: "bind", Source: "/etc/hosts", Target: "/hosts", ReadOnly: true},
		},
		CapDrop:         []string{"NET_RAW", "MKNOD"},
		CapAdd:          []string{"NET_ADMIN"},
		NoNewPrivileges: true,
		User:            "1000:1000",
		WorkingDir:      "/app",
		Hostname:        "web-1",
		Init:            true,
		ReadOnlyRootFS:  true,
		CgroupParent:    "sca.slice",
		Limits: podman.Limits{
			MemoryBytes:     512 << 20,
			MemorySwapBytes: 1 << 30,
			CPUShares:       512,
			CPUQuotaMicros:  100000,
			CPUPeriodMicros: 100000,
			PidsLimit:       256,
		},
		Health: &podman.Health{
			Test:        []string{"CMD", "wget", "-q", "localhost:8080/healthz"},
			Interval:    30 * time.Second,
			Timeout:     5 * time.Second,
			StartPeriod: 10 * time.Second,
			Retries:     3,
		},
		Log: podman.LogConfig{
			Driver:       "json-file",
			MaxSizeBytes: 10 << 20,
			MaxFiles:     3,
		},
		SecretEnv:   map[string]string{"DB_PASSWORD": "dbpass"},
		Secrets:     []podman.SecretMount{{Name: "tls", Target: "/run/secrets/tls", Mode: 0o400}},
		IDMap:       podman.IDMap{HostBase: 1000000, Size: 65536},
		StorageOpts: map[string]string{"size": "10G"},
		Sysctls:     map[string]string{"net.ipv4.ip_forward": "1"},
	})
}

func TestBuildSpecGenerator_PortsTCPAndUDP(t *testing.T) {
	goldenSpec(t, "specgen_ports", podman.ContainerSpec{
		Name:  "dns",
		Image: "coredns:latest",
		Ports: []podman.PortPublish{
			{HostIP: "0.0.0.0", HostPort: 53, ContainerPort: 53, Protocol: "udp"},
			{HostIP: "127.0.0.1", HostPort: 8053, ContainerPort: 53, Protocol: "tcp"},
		},
	})
}

func TestBuildSpecGenerator_NetworkAliases(t *testing.T) {
	goldenSpec(t, "specgen_networks", podman.ContainerSpec{
		Name:  "web",
		Image: "alpine:3.20",
		Networks: []podman.NetAttach{
			{Name: "sca-net", Aliases: []string{"web"}},
			{Name: "default"},
		},
	})
}

func TestBuildSpecGenerator_IDMap(t *testing.T) {
	goldenSpec(t, "specgen_idmap", podman.ContainerSpec{
		Name:  "web",
		Image: "alpine:3.20",
		IDMap: podman.IDMap{HostBase: 1000000, Size: 65536},
	})
}

func TestBuildSpecGenerator_Secrets(t *testing.T) {
	goldenSpec(t, "specgen_secrets", podman.ContainerSpec{
		Name:      "web",
		Image:     "alpine:3.20",
		SecretEnv: map[string]string{"TOKEN": "api-token"},
		Secrets: []podman.SecretMount{
			{Name: "tls", Target: "/run/secrets/tls", Mode: 0o400},
			{Name: "plain", Target: "/run/secrets/plain"},
		},
	})
}

func TestBuildSpecGenerator_HealthConfig(t *testing.T) {
	goldenSpec(t, "specgen_health", podman.ContainerSpec{
		Name:  "web",
		Image: "alpine:3.20",
		Health: &podman.Health{
			Test:        []string{"CMD-SHELL", "wget -q localhost:8080/healthz"},
			Interval:    30 * time.Second,
			Timeout:     5 * time.Second,
			StartPeriod: 10 * time.Second,
			Retries:     3,
		},
	})
}

func TestBuildSpecGenerator_EmptyOptionalOmitted(t *testing.T) {
	goldenSpec(t, "specgen_empty_optional", podman.ContainerSpec{
		Name:  "web",
		Image: "alpine:3.20",
		// No cap_add, no limits, no health, no networks, no ports.
	})
}

// The nested profile and shm_size map onto libpod's specgen fields.
func TestBuildSpecGenerator_NestedProfile(t *testing.T) {
	goldenSpec(t, "specgen_nested", podman.ContainerSpec{
		Name:         "ws",
		Image:        "alpine:3.20",
		ShmSizeBytes: 1 << 30,
		CapDrop:      []string{"ALL"},
		CapAdd:       []string{"CHOWN", "SETGID", "SETUID", "SYS_ADMIN"},
		Devices:      []string{"/dev/fuse", "/dev/net/tun"},
		Security: &podman.SecurityOpts{
			LabelDisable: true, SeccompProfilePath: "/etc/scagent/seccomp-nested.json",
			AppArmorProfile: "unconfined", Unmask: []string{"/proc/*"},
		},
		IDMap: podman.IDMap{HostBase: 1131072, Size: 327680},
	})
}
