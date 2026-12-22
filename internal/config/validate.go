// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Validate checks every safety rail in the config and returns all problems
// joined into one error. It never touches the filesystem or network.
func (c *Config) Validate() error {
	var errs []error

	if c.Ports.Range[0] >= c.Ports.Range[1] {
		errs = append(errs, fmt.Errorf("ports.range: lo (%d) must be < hi (%d)", c.Ports.Range[0], c.Ports.Range[1]))
	}
	if c.Ports.Range[0] < 1024 || c.Ports.Range[1] > 65535 {
		errs = append(errs, fmt.Errorf("ports.range: [%d, %d] must stay within 1024..65535", c.Ports.Range[0], c.Ports.Range[1]))
	}
	if c.Agent.APIPort == c.Wireguard.ListenPort {
		errs = append(errs, fmt.Errorf("agent.api_port (%d) must differ from wireguard.listen_port (%d)", c.Agent.APIPort, c.Wireguard.ListenPort))
	}
	if c.Limits.Overcommit.CPU < 0.1 || c.Limits.Overcommit.Memory < 0.1 || c.Limits.Overcommit.Disk < 0.1 {
		errs = append(errs, fmt.Errorf("limits.overcommit: cpu/memory/disk must each be >= 0.1 (got %v/%v/%v)", c.Limits.Overcommit.CPU, c.Limits.Overcommit.Memory, c.Limits.Overcommit.Disk))
	}
	if c.Limits.MaxDeployments < 1 {
		errs = append(errs, fmt.Errorf("limits.max_deployments (%d) must be >= 1", c.Limits.MaxDeployments))
	}
	if c.Nested.IDMapBlocks < 2 || c.Nested.IDMapBlocks > 64 {
		errs = append(errs, fmt.Errorf("nested.idmap_blocks (%d) must be within 2..64", c.Nested.IDMapBlocks))
	}
	if p := c.Nested.SeccompProfile; p != "" && !strings.HasPrefix(p, "/") {
		errs = append(errs, fmt.Errorf("nested.seccomp_profile %q must be an absolute path", p))
	}
	if c.Limits.MaxShmBytes < 0 {
		errs = append(errs, fmt.Errorf("limits.max_shm_bytes must be >= 0"))
	}
	if c.Limits.NestedPidsLimit < 0 {
		errs = append(errs, fmt.Errorf("limits.nested_pids_limit must be >= 0"))
	}
	if c.Agent.RuntimeDir != "" && !strings.HasPrefix(c.Agent.RuntimeDir, "/") {
		errs = append(errs, fmt.Errorf("agent.runtime_dir %q must be an absolute path", c.Agent.RuntimeDir))
	}
	if c.Wireguard.DataPath != "wireguard" && c.Wireguard.DataPath != "direct" {
		errs = append(errs, fmt.Errorf("wireguard.data_path %q must be \"wireguard\" or \"direct\"", c.Wireguard.DataPath))
	}
	if c.Disk.PressurePolicy != "refuse" && c.Disk.PressurePolicy != "stop_largest" {
		errs = append(errs, fmt.Errorf("disk.pressure_policy %q must be \"refuse\" or \"stop_largest\"", c.Disk.PressurePolicy))
	}
	if c.Disk.LowFreePercent <= c.Disk.CriticalFreePercent {
		errs = append(errs, fmt.Errorf("disk.low_free_percent (%d) must be > disk.critical_free_percent (%d)", c.Disk.LowFreePercent, c.Disk.CriticalFreePercent))
	}
	if c.Quota.ProjectIDBase < 1 {
		errs = append(errs, fmt.Errorf("quota.project_id_base (%d) must be >= 1", c.Quota.ProjectIDBase))
	}
	if !strings.HasPrefix(c.Quota.MountPoint, "/") {
		errs = append(errs, fmt.Errorf("quota.mount_point %q must be an absolute path", c.Quota.MountPoint))
	}
	if c.Firewall.MinPrefixV4 < 8 || c.Firewall.MinPrefixV4 > 32 {
		errs = append(errs, fmt.Errorf("firewall.min_prefix_v4 (%d) must be within 8..32", c.Firewall.MinPrefixV4))
	}
	if c.Firewall.MinPrefixV6 < 8 || c.Firewall.MinPrefixV6 > 128 {
		errs = append(errs, fmt.Errorf("firewall.min_prefix_v6 (%d) must be within 8..128", c.Firewall.MinPrefixV6))
	}
	for _, entry := range c.Features.RegistryAllowlist {
		if strings.ContainsAny(entry, "/ ") {
			errs = append(errs, fmt.Errorf("features.registry_allowlist entry %q must be a bare registry host (no path or space)", entry))
		}
	}
	if k := c.Backup.RecoveryPublicKey; k != "" {
		if b, err := base64.StdEncoding.DecodeString(k); err != nil || len(b) != 32 {
			errs = append(errs, fmt.Errorf("backup.recovery_public_key must be a base64 32-byte X25519 public key"))
		}
	}
	return errors.Join(errs...)
}
