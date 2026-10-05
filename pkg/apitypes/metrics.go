// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"time"
)

// HostSample is one host metrics sample (guide §15.2).
type HostSample struct {
	Time       time.Time      `json:"time"`
	CPU        HostCPU        `json:"cpu"`
	Memory     HostMemory     `json:"memory"`
	Disks      []HostDisk     `json:"disks"`
	Network    HostNetwork    `json:"network"`
	Tunnel     HostTunnel     `json:"tunnel"`
	Allocated  HostAllocated  `json:"allocated"`
	Containers HostContainers `json:"containers"`
}

// HostCPU is the cpu part of HostSample.
type HostCPU struct {
	Percent float64   `json:"percent"`
	PerCore []float64 `json:"per_core"`
	Load1   float64   `json:"load1"`
	Load5   float64   `json:"load5"`
	Load15  float64   `json:"load15"`
}

// HostMemory is the memory part of HostSample.
type HostMemory struct {
	TotalBytes     int64 `json:"total_bytes"`
	UsedBytes      int64 `json:"used_bytes"`
	AvailableBytes int64 `json:"available_bytes"`
	SwapUsedBytes  int64 `json:"swap_used_bytes"`
}

// HostDisk is one disk in HostSample.
type HostDisk struct {
	Mount       string `json:"mount"`
	TotalBytes  int64  `json:"total_bytes"`
	UsedBytes   int64  `json:"used_bytes"`
	InodesUsed  int64  `json:"inodes_used"`
	InodesTotal int64  `json:"inodes_total"`
}

// HostNetwork is the network part of HostSample.
type HostNetwork struct {
	RXBytes int64   `json:"rx_bytes"`
	TXBytes int64   `json:"tx_bytes"`
	RXBps   float64 `json:"rx_bps"`
	TXBps   float64 `json:"tx_bps"`
}

// HostTunnel is the tunnel part of HostSample.
type HostTunnel struct {
	RXBytes int64 `json:"rx_bytes"`
	TXBytes int64 `json:"tx_bytes"`
}

// HostAllocated is the allocated part of HostSample.
type HostAllocated struct {
	MemoryBytes   int64 `json:"memory_bytes"`
	CPUMillicores int64 `json:"cpu_millicores"`
	DiskBytes     int64 `json:"disk_bytes"`
	Ports         int   `json:"ports"`
}

// HostContainers is the containers part of HostSample.
type HostContainers struct {
	Running   int `json:"running"`
	Stopped   int `json:"stopped"`
	Unhealthy int `json:"unhealthy"`
}

// DeploymentSample is one per-deployment metrics sample (guide §15.2).
type DeploymentSample struct {
	DeploymentID string                   `json:"deployment_id"`
	Time         time.Time                `json:"time"`
	Services     map[string]ServiceSample `json:"services"`
	Disk         DeploymentSampleDisk     `json:"disk"`
}

// ServiceSample is one service in a DeploymentSample (guide §15.2).
type ServiceSample struct {
	State            string  `json:"state"`
	CPUPercent       float64 `json:"cpu_percent"`
	MemoryBytes      int64   `json:"memory_bytes"`
	MemoryLimitBytes int64   `json:"memory_limit_bytes"`
	NetRXBytes       int64   `json:"net_rx_bytes"`
	NetTXBytes       int64   `json:"net_tx_bytes"`
	BlockReadBytes   int64   `json:"block_read_bytes"`
	BlockWriteBytes  int64   `json:"block_write_bytes"`
	Pids             int     `json:"pids"`
	Restarts         int     `json:"restarts"`
	OOMKilled        bool    `json:"oom_killed"`
	Health           string  `json:"health,omitempty"`
}

// DeploymentSampleDisk is the disk part of DeploymentSample.
type DeploymentSampleDisk struct {
	UsedBytes  int64 `json:"used_bytes"`
	QuotaBytes int64 `json:"quota_bytes"`
}

// MetricsPushBody is the agent→CP metrics push batch (guide §15.2,
// task 33): one compact batch of host and deployment samples, signed
// like a heartbeat. At most 1 000 samples per POST.
type MetricsPushBody struct {
	AgentID     string             `json:"agent_id"`
	Host        []HostSample       `json:"host"`
	Deployments []DeploymentSample `json:"deployments"`
}
