// SPDX-License-Identifier: Apache-2.0

package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestValidate_Table(t *testing.T) {
	cases := []struct {
		name  string
		mut   func(*Config)
		check func(*Config) bool
	}{
		{"port range lo >= hi", func(c *Config) { c.Ports.Range = [2]int{30000, 20000} }, func(c *Config) bool { return c.Ports.Range[0] >= c.Ports.Range[1] }},
		{"port range below 1024", func(c *Config) { c.Ports.Range = [2]int{800, 900} }, func(c *Config) bool { return c.Ports.Range[0] < 1024 }},
		{"port range above 65535", func(c *Config) { c.Ports.Range = [2]int{60000, 70000} }, func(c *Config) bool { return c.Ports.Range[1] > 65535 }},
		{"api_port equals wg listen_port", func(c *Config) { c.Agent.APIPort = c.Wireguard.ListenPort }, func(c *Config) bool { return c.Agent.APIPort == c.Wireguard.ListenPort }},
		{"overcommit below 0.1", func(c *Config) { c.Limits.Overcommit.CPU = 0.05 }, func(c *Config) bool { return c.Limits.Overcommit.CPU < 0.1 }},
		{"max_deployments below 1", func(c *Config) { c.Limits.MaxDeployments = 0 }, func(c *Config) bool { return c.Limits.MaxDeployments < 1 }},
		{"data_path not in set", func(c *Config) { c.Wireguard.DataPath = "tunnel" }, func(c *Config) bool { return c.Wireguard.DataPath != "wireguard" && c.Wireguard.DataPath != "direct" }},
		{"pressure_policy invalid", func(c *Config) { c.Disk.PressurePolicy = "panic" }, func(c *Config) bool {
			return c.Disk.PressurePolicy != "refuse" && c.Disk.PressurePolicy != "stop_largest"
		}},
		{"low_free <= critical_free", func(c *Config) { c.Disk.LowFreePercent = 2 }, func(c *Config) bool { return c.Disk.LowFreePercent <= c.Disk.CriticalFreePercent }},
		{"min_prefix_v4 outside 8..32", func(c *Config) { c.Firewall.MinPrefixV4 = 4 }, func(c *Config) bool { return c.Firewall.MinPrefixV4 < 8 || c.Firewall.MinPrefixV4 > 32 }},
		{"registry_allowlist entry with slash", func(c *Config) { c.Features.RegistryAllowlist = []string{"docker.io/library"} }, func(c *Config) bool { return strings.ContainsAny(c.Features.RegistryAllowlist[0], "/ ") }},
		{"registry_allowlist entry with space", func(c *Config) { c.Features.RegistryAllowlist = []string{"docker io"} }, func(c *Config) bool { return strings.ContainsAny(c.Features.RegistryAllowlist[0], "/ ") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := Default()
			tc.mut(&c)
			if err := c.Validate(); err == nil {
				t.Fatalf("Validate() = nil, want error for %s", tc.name)
			}
		})
	}
}

func TestValidate_ReportsAllProblems(t *testing.T) {
	c := Default()
	c.Ports.Range = [2]int{30000, 20000} // lo >= hi
	c.Limits.MaxDeployments = 0          // < 1
	c.Disk.PressurePolicy = "panic"      // invalid
	err := c.Validate()
	if err == nil {
		t.Fatal("Validate() = nil, want errors")
	}
	msg := err.Error()
	for _, want := range []string{"ports.range", "max_deployments", "pressure_policy"} {
		if !strings.Contains(msg, want) {
			t.Errorf("Validate() error should mention %q, got: %v", want, err)
		}
	}
}

func TestEnvOverrides(t *testing.T) {
	env := map[string]string{
		"SCA_DATA_DIR":      "/srv/sca",
		"SCA_CONFIG_DIR":    "/srv/sca/etc",
		"SCA_PODMAN_SOCKET": "/run/user/1000/podman.sock",
		"SCA_API_PORT":      "9443",
		"SCA_WG_PORT":       "51821",
		"SCA_DATA_PATH":     "direct",
		"SCA_LOG_LEVEL":     "debug",
	}
	cfg, err := Load(filepath.Join(t.TempDir(), "missing.yaml"), func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Agent.DataDir != "/srv/sca" {
		t.Errorf("DataDir = %q, want /srv/sca", cfg.Agent.DataDir)
	}
	if cfg.Agent.ConfigDir != "/srv/sca/etc" {
		t.Errorf("ConfigDir = %q, want /srv/sca/etc", cfg.Agent.ConfigDir)
	}
	if cfg.Podman.Socket != "/run/user/1000/podman.sock" {
		t.Errorf("Socket = %q", cfg.Podman.Socket)
	}
	if cfg.Agent.APIPort != 9443 {
		t.Errorf("APIPort = %d, want 9443", cfg.Agent.APIPort)
	}
	if cfg.Wireguard.ListenPort != 51821 {
		t.Errorf("ListenPort = %d, want 51821", cfg.Wireguard.ListenPort)
	}
	if cfg.Wireguard.DataPath != "direct" {
		t.Errorf("DataPath = %q, want direct", cfg.Wireguard.DataPath)
	}
	if cfg.LogLevel != "debug" {
		t.Errorf("LogLevel = %q, want debug", cfg.LogLevel)
	}
}

func TestEnvOverrides_InvalidPortIgnored(t *testing.T) {
	env := map[string]string{"SCA_API_PORT": "not-a-number"}
	cfg, err := Load(filepath.Join(t.TempDir(), "missing.yaml"), func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Agent.APIPort != Default().Agent.APIPort {
		t.Errorf("APIPort = %d, want default %d", cfg.Agent.APIPort, Default().Agent.APIPort)
	}
}
