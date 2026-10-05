// SPDX-License-Identifier: Apache-2.0

// Package prom renders the host and deployment metrics samples as
// Prometheus text exposition (guide §15.2, GET /v1/metrics/prometheus).
// Series are named scagent_host_*, scagent_container_* and
// scagent_deployment_*; container and deployment series carry only the
// deployment and service labels (never hostnames, env, image names or
// other user-supplied text, to keep cardinality bounded). Host disk
// series carry the mount label (the agent's own disk layout, not user
// input). Output is deterministic: families and series are sorted, and
// NaN/Inf values are skipped.
package prom

import (
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// WriteAll renders the host sample and every deployment sample.
func WriteAll(w io.Writer, host apitypes.HostSample, deployments []apitypes.DeploymentSample) error {
	if err := writeHost(w, host); err != nil {
		return err
	}
	return writeDeployments(w, deployments)
}

// writeHost renders the host sample. Families are emitted in a fixed
// order; series within a family are sorted by label values.
func writeHost(w io.Writer, h apitypes.HostSample) error {
	g := func(name, help string, labels map[string]string, v float64) error {
		return writeSample(w, "gauge", name, help, labels, v)
	}
	c := func(name, help string, labels map[string]string, v float64) error {
		return writeSample(w, "counter", name, help, labels, v)
	}
	if err := g("scagent_host_cpu_percent", "Host CPU usage percent.", nil, h.CPU.Percent); err != nil {
		return err
	}
	if err := g("scagent_host_cpu_load1", "Host 1-minute load average.", nil, h.CPU.Load1); err != nil {
		return err
	}
	if err := g("scagent_host_cpu_load5", "Host 5-minute load average.", nil, h.CPU.Load5); err != nil {
		return err
	}
	if err := g("scagent_host_cpu_load15", "Host 15-minute load average.", nil, h.CPU.Load15); err != nil {
		return err
	}
	if err := g("scagent_host_memory_total_bytes", "Host total memory bytes.", nil, float64(h.Memory.TotalBytes)); err != nil {
		return err
	}
	if err := g("scagent_host_memory_used_bytes", "Host used memory bytes.", nil, float64(h.Memory.UsedBytes)); err != nil {
		return err
	}
	if err := g("scagent_host_memory_available_bytes", "Host available memory bytes.", nil, float64(h.Memory.AvailableBytes)); err != nil {
		return err
	}
	if err := g("scagent_host_memory_swap_used_bytes", "Host used swap bytes.", nil, float64(h.Memory.SwapUsedBytes)); err != nil {
		return err
	}
	disks := append([]apitypes.HostDisk(nil), h.Disks...)
	sort.Slice(disks, func(i, j int) bool { return disks[i].Mount < disks[j].Mount })
	for _, d := range disks {
		labels := map[string]string{"mount": d.Mount}
		if err := g("scagent_host_disk_used_bytes", "Host disk used bytes.", labels, float64(d.UsedBytes)); err != nil {
			return err
		}
		if err := g("scagent_host_disk_total_bytes", "Host disk total bytes.", labels, float64(d.TotalBytes)); err != nil {
			return err
		}
		if err := g("scagent_host_disk_inodes_used", "Host disk inodes used.", labels, float64(d.InodesUsed)); err != nil {
			return err
		}
		if err := g("scagent_host_disk_inodes_total", "Host disk inodes total.", labels, float64(d.InodesTotal)); err != nil {
			return err
		}
	}
	if err := c("scagent_host_network_rx_bytes_total", "Host network bytes received.", nil, float64(h.Network.RXBytes)); err != nil {
		return err
	}
	if err := c("scagent_host_network_tx_bytes_total", "Host network bytes sent.", nil, float64(h.Network.TXBytes)); err != nil {
		return err
	}
	if err := g("scagent_host_network_rx_bps", "Host network receive rate bytes/s.", nil, h.Network.RXBps); err != nil {
		return err
	}
	if err := g("scagent_host_network_tx_bps", "Host network transmit rate bytes/s.", nil, h.Network.TXBps); err != nil {
		return err
	}
	if err := c("scagent_host_tunnel_rx_bytes_total", "Host tunnel bytes received.", nil, float64(h.Tunnel.RXBytes)); err != nil {
		return err
	}
	if err := c("scagent_host_tunnel_tx_bytes_total", "Host tunnel bytes sent.", nil, float64(h.Tunnel.TXBytes)); err != nil {
		return err
	}
	if err := g("scagent_host_allocated_memory_bytes", "Host memory allocated to deployments.", nil, float64(h.Allocated.MemoryBytes)); err != nil {
		return err
	}
	if err := g("scagent_host_allocated_cpu_millicores", "Host CPU millicores allocated to deployments.", nil, float64(h.Allocated.CPUMillicores)); err != nil {
		return err
	}
	if err := g("scagent_host_allocated_disk_bytes", "Host disk bytes allocated to deployments.", nil, float64(h.Allocated.DiskBytes)); err != nil {
		return err
	}
	if err := g("scagent_host_allocated_ports", "Host ports allocated to deployments.", nil, float64(h.Allocated.Ports)); err != nil {
		return err
	}
	if err := g("scagent_host_containers_running", "Host running containers.", nil, float64(h.Containers.Running)); err != nil {
		return err
	}
	if err := g("scagent_host_containers_stopped", "Host stopped containers.", nil, float64(h.Containers.Stopped)); err != nil {
		return err
	}
	if err := g("scagent_host_containers_unhealthy", "Host unhealthy containers.", nil, float64(h.Containers.Unhealthy)); err != nil {
		return err
	}
	return nil
}

// writeDeployments renders every deployment sample, sorted by id.
func writeDeployments(w io.Writer, deployments []apitypes.DeploymentSample) error {
	sorted := append([]apitypes.DeploymentSample(nil), deployments...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].DeploymentID < sorted[j].DeploymentID })
	for _, d := range sorted {
		if err := writeDeployment(w, d); err != nil {
			return err
		}
	}
	return nil
}

// writeDeployment renders one deployment sample: one series per service
// (sorted by name) plus the disk block.
func writeDeployment(w io.Writer, d apitypes.DeploymentSample) error {
	dep := map[string]string{"deployment": d.DeploymentID}
	services := make([]string, 0, len(d.Services))
	for svc := range d.Services {
		services = append(services, svc)
	}
	sort.Strings(services)
	for _, svc := range services {
		s := d.Services[svc]
		labels := map[string]string{"deployment": d.DeploymentID, "service": svc}
		if err := writeSample(w, "gauge", "scagent_container_cpu_percent", "Service CPU usage percent.", labels, s.CPUPercent); err != nil {
			return err
		}
		if err := writeSample(w, "gauge", "scagent_container_memory_bytes", "Service memory usage bytes.", labels, float64(s.MemoryBytes)); err != nil {
			return err
		}
		if err := writeSample(w, "gauge", "scagent_container_memory_limit_bytes", "Service memory limit bytes.", labels, float64(s.MemoryLimitBytes)); err != nil {
			return err
		}
		if err := writeSample(w, "counter", "scagent_container_net_rx_bytes_total", "Service network bytes received.", labels, float64(s.NetRXBytes)); err != nil {
			return err
		}
		if err := writeSample(w, "counter", "scagent_container_net_tx_bytes_total", "Service network bytes sent.", labels, float64(s.NetTXBytes)); err != nil {
			return err
		}
		if err := writeSample(w, "counter", "scagent_container_block_read_bytes_total", "Service block bytes read.", labels, float64(s.BlockReadBytes)); err != nil {
			return err
		}
		if err := writeSample(w, "counter", "scagent_container_block_write_bytes_total", "Service block bytes written.", labels, float64(s.BlockWriteBytes)); err != nil {
			return err
		}
		if err := writeSample(w, "gauge", "scagent_container_pids", "Service process count.", labels, float64(s.Pids)); err != nil {
			return err
		}
		if err := writeSample(w, "counter", "scagent_container_restarts", "Service restart count.", labels, float64(s.Restarts)); err != nil {
			return err
		}
		if err := writeSample(w, "gauge", "scagent_container_oom_killed", "Service OOM-killed flag.", labels, boolFloat(s.OOMKilled)); err != nil {
			return err
		}
		// Health: healthy=1, unhealthy=0; starting and empty are not
		// exported (they carry no signal).
		switch s.Health {
		case "healthy":
			if err := writeSample(w, "gauge", "scagent_container_health", "Service health.", labels, 1); err != nil {
				return err
			}
		case "unhealthy":
			if err := writeSample(w, "gauge", "scagent_container_health", "Service health.", labels, 0); err != nil {
				return err
			}
		}
	}
	if err := writeSample(w, "gauge", "scagent_deployment_disk_used_bytes", "Deployment disk used bytes.", dep, float64(d.Disk.UsedBytes)); err != nil {
		return err
	}
	return writeSample(w, "gauge", "scagent_deployment_disk_quota_bytes", "Deployment disk quota bytes.", dep, float64(d.Disk.QuotaBytes))
}

// writeSample writes one series with its HELP and TYPE lines (once per
// family, in first-seen order). NaN and Inf values are skipped.
func writeSample(w io.Writer, typ, name, help string, labels map[string]string, v float64) error {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return nil
	}
	if _, err := fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ); err != nil {
		return err
	}
	if _, err := io.WriteString(w, name); err != nil {
		return err
	}
	if len(labels) > 0 {
		keys := make([]string, 0, len(labels))
		for k := range labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if _, err := io.WriteString(w, "{"); err != nil {
			return err
		}
		for i, k := range keys {
			if i > 0 {
				if _, err := io.WriteString(w, ","); err != nil {
					return err
				}
			}
			// %q escapes backslash, quote and newline exactly like the
			// Prometheus text format requires.
			if _, err := fmt.Fprintf(w, "%s=%q", k, labels[k]); err != nil {
				return err
			}
		}
		if _, err := io.WriteString(w, "}"); err != nil {
			return err
		}
	}
	// 'f' with -1 precision never uses scientific notation.
	_, err := fmt.Fprintf(w, " %s\n", strconv.FormatFloat(v, 'f', -1, 64))
	return err
}

func boolFloat(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
