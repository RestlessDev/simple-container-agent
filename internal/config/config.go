// SPDX-License-Identifier: Apache-2.0

package config

import (
	"time"
)

// Default returns the configuration with every key at its documented
// default (spec §9). Load decodes into a Default, so absent keys keep
// these values.
func Default() Config {
	return Config{
		Agent: AgentConfig{
			Listen:     "",
			APIPort:    8443,
			DataDir:    "/var/lib/scagent",
			RuntimeDir: "/run/scagent",
			ConfigDir:  "/etc/scagent",
		},
		Podman: PodmanConfig{
			Socket: "/run/podman/podman.sock",
		},
		Ports: PortsConfig{
			Range:       [2]int{20000, 39999},
			BindAddress: "",
		},
		Limits: LimitsConfig{
			ReserveMemory:            512 * MiB,
			ReserveCPUMillicores:     1000,
			Overcommit:               OvercommitConfig{CPU: 4.0, Memory: 1.0, Disk: 1.0},
			MaxDeployments:           50,
			MaxPortsPerDeployment:    128,
			MaxServicesPerDeployment: 32,
			MaxComposeBytes:          256 * KiB,
			MaxShmBytes:              2 * GiB,
			NestedPidsLimit:          4096,
		},
		Defaults: DefaultsConfig{
			ServiceMemory:    512 * MiB,
			ServicePidsLimit: 512,
			LayerQuota:       2 * GiB,
			StopTimeout:      Duration(10 * time.Second),
		},
		Logs: LogsConfig{
			MaxSize:  50 * MiB,
			MaxFiles: 3,
		},
		Features: FeaturesConfig{
			Exec:           false,
			IPv6:           false,
			PersistSecrets: true,
			HostRestarts:   true,
		},
		Nested: NestedConfig{IDMapBlocks: 5},
		Disk: DiskConfig{
			LowFreePercent:      10,
			CriticalFreePercent: 3,
			PressurePolicy:      "refuse",
		},
		Quota: QuotaConfig{
			MountPoint:    "/var/lib/scagent",
			ProjectIDBase: 10000,
			Required:      false,
		},
		Reconcile: ReconcileConfig{
			Interval: Duration(30 * time.Second),
		},
		Firewall: FirewallConfig{
			AllowBroadCIDRs: false,
			MinPrefixV4:     16,
			MinPrefixV6:     48,
		},
		Wireguard: WireguardConfig{
			DataPath:          "wireguard",
			AllowDirect:       false,
			Interface:         "wg-sca",
			ListenPort:        51820,
			ListenPublic:      true,
			ReresolveInterval: Duration(60 * time.Second),
		},
		Metrics: MetricsConfig{
			SampleInterval: Duration(5 * time.Second),
			Retention:      Duration(168 * time.Hour),
		},
		LogLevel: "info",
	}
}
