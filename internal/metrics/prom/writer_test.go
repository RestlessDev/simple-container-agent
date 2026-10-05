// SPDX-License-Identifier: Apache-2.0

package prom

import (
	"math"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func hostSample() apitypes.HostSample {
	return apitypes.HostSample{
		CPU: apitypes.HostCPU{Percent: 23.5, Load1: 1.5, Load5: 1.2, Load15: 1.0},
		Memory: apitypes.HostMemory{
			TotalBytes: 16 << 30, UsedBytes: 8 << 30, AvailableBytes: 8 << 30, SwapUsedBytes: 1 << 30,
		},
		Disks: []apitypes.HostDisk{
			{Mount: "/var/lib/scagent", TotalBytes: 100 << 30, UsedBytes: 40 << 30, InodesUsed: 1000, InodesTotal: 10000},
		},
		Network: apitypes.HostNetwork{RXBytes: 1000, TXBytes: 2000, RXBps: 10, TXBps: 20},
		Tunnel:  apitypes.HostTunnel{RXBytes: 500, TXBytes: 600},
		Allocated: apitypes.HostAllocated{
			MemoryBytes: 4 << 30, CPUMillicores: 2000, DiskBytes: 10 << 30, Ports: 3,
		},
		Containers: apitypes.HostContainers{Running: 2, Stopped: 1, Unhealthy: 0},
	}
}

func deploymentSamples() []apitypes.DeploymentSample {
	return []apitypes.DeploymentSample{
		{
			DeploymentID: "app-1",
			Services: map[string]apitypes.ServiceSample{
				"web": {State: "running", CPUPercent: 12.5, MemoryBytes: 100, MemoryLimitBytes: 200,
					NetRXBytes: 10, NetTXBytes: 20, BlockReadBytes: 30, BlockWriteBytes: 40,
					Pids: 5, Restarts: 1, OOMKilled: true, Health: "healthy"},
			},
			Disk: apitypes.DeploymentSampleDisk{UsedBytes: 700, QuotaBytes: 1000},
		},
	}
}

func TestProm_NamesAndLabels(t *testing.T) {
	var b strings.Builder
	if err := WriteAll(&b, hostSample(), deploymentSamples()); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"scagent_host_cpu_percent 23.5",
		"scagent_host_memory_used_bytes 8589934592",
		"scagent_host_disk_used_bytes{mount=\"/var/lib/scagent\"} 42949672960",
		"scagent_host_network_rx_bytes_total 1000",
		"scagent_host_tunnel_rx_bytes_total 500",
		"scagent_host_allocated_ports 3",
		"scagent_host_containers_running 2",
		`scagent_container_cpu_percent{deployment="app-1",service="web"} 12.5`,
		`scagent_container_memory_bytes{deployment="app-1",service="web"} 100`,
		`scagent_container_net_rx_bytes_total{deployment="app-1",service="web"} 10`,
		`scagent_container_restarts{deployment="app-1",service="web"} 1`,
		`scagent_container_oom_killed{deployment="app-1",service="web"} 1`,
		`scagent_container_health{deployment="app-1",service="web"} 1`,
		`scagent_deployment_disk_used_bytes{deployment="app-1"} 700`,
		`scagent_deployment_disk_quota_bytes{deployment="app-1"} 1000`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q\n---\n%s", want, out)
		}
	}
}

func TestProm_LabelsOnlyDeploymentAndService(t *testing.T) {
	var b strings.Builder
	if err := WriteAll(&b, hostSample(), deploymentSamples()); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(b.String(), "\n") {
		if !strings.HasPrefix(line, "scagent_") {
			continue
		}
		open, close := strings.Index(line, "{"), strings.Index(line, "}")
		if open < 0 || close < 0 {
			continue // HELP/TYPE lines carry no labels
		}
		// Every label name is deployment, service or mount (host disks).
		labels := line[open+1 : close]
		for _, kv := range strings.Split(labels, ",") {
			if kv == "" {
				continue
			}
			name := kv[:strings.Index(kv, "=")]
			switch name {
			case "deployment", "service", "mount":
			default:
				t.Errorf("unexpected label %q in %q", name, line)
			}
		}
	}
}

func TestProm_Deterministic(t *testing.T) {
	var a, b strings.Builder
	if err := WriteAll(&a, hostSample(), deploymentSamples()); err != nil {
		t.Fatal(err)
	}
	if err := WriteAll(&b, hostSample(), deploymentSamples()); err != nil {
		t.Fatal(err)
	}
	if a.String() != b.String() {
		t.Fatal("output is not deterministic")
	}
}

func TestProm_EscapesLabelValues(t *testing.T) {
	samples := []apitypes.DeploymentSample{
		{DeploymentID: `app"1\2`, Services: map[string]apitypes.ServiceSample{
			"web\nx": {State: "running", CPUPercent: 1},
		}},
	}
	var b strings.Builder
	if err := WriteAll(&b, apitypes.HostSample{}, samples); err != nil {
		t.Fatal(err)
	}
	want := `scagent_container_cpu_percent{deployment="app\"1\\2",service="web\nx"} 1`
	if !strings.Contains(b.String(), want) {
		t.Fatalf("escaping wrong\nwant: %s\ngot:\n%s", want, b.String())
	}
}

func TestProm_SkipsNaNInf(t *testing.T) {
	samples := []apitypes.DeploymentSample{
		{DeploymentID: "app-1", Services: map[string]apitypes.ServiceSample{
			"web": {State: "running", CPUPercent: nan()},
		}},
	}
	var b strings.Builder
	if err := WriteAll(&b, apitypes.HostSample{CPU: apitypes.HostCPU{Percent: inf()}}, samples); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "NaN") || strings.Contains(b.String(), "+Inf") {
		t.Fatalf("NaN/Inf leaked into output:\n%s", b.String())
	}
}

func TestProm_HealthMapping(t *testing.T) {
	samples := []apitypes.DeploymentSample{
		{DeploymentID: "app-1", Services: map[string]apitypes.ServiceSample{
			"healthy":   {State: "running", Health: "healthy"},
			"unhealthy": {State: "running", Health: "unhealthy"},
			"starting":  {State: "running", Health: "starting"},
			"none":      {State: "running", Health: ""},
		}},
	}
	var b strings.Builder
	if err := WriteAll(&b, apitypes.HostSample{}, samples); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, `scagent_container_health{deployment="app-1",service="healthy"} 1`) {
		t.Errorf("healthy should map to 1:\n%s", out)
	}
	if !strings.Contains(out, `scagent_container_health{deployment="app-1",service="unhealthy"} 0`) {
		t.Errorf("unhealthy should map to 0:\n%s", out)
	}
	if strings.Contains(out, `scagent_container_health{deployment="app-1",service="starting"}`) {
		t.Errorf("starting must not be exported:\n%s", out)
	}
	if strings.Contains(out, `scagent_container_health{deployment="app-1",service="none"}`) {
		t.Errorf("empty health must not be exported:\n%s", out)
	}
}

func nan() float64 { return math.NaN() }

func inf() float64 { return math.Inf(1) }
