// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"time"
)

// RegisterRequest is the body of POST /v1/register (guide §5.3).
type RegisterRequest struct {
	Token      string            `json:"token"`
	Agent      RegisterAgent     `json:"agent"`
	PublicKeys PublicKeys        `json:"public_keys"`
	Labels     map[string]string `json:"labels,omitempty"`
	Facts      HostFacts         `json:"facts"`
}

// RegisterAgent is the agent part of RegisterRequest (guide §5.3).
type RegisterAgent struct {
	Version         string   `json:"version"`
	APIVersions     []string `json:"api_versions"`
	MachineID       string   `json:"machine_id"`
	CloudInstanceID string   `json:"cloud_instance_id,omitempty"`
}

// RegisterResponse is the response of POST /v1/register (guide §5.3).
type RegisterResponse struct {
	AgentID            string         `json:"agent_id"`
	CP                 CPInfo         `json:"cp"`
	Tunnel             RegisterTunnel `json:"tunnel"`
	FleetConfig        SignedBundle   `json:"fleet_config"`
	HeartbeatIntervalS int            `json:"heartbeat_interval_s"`
	WebhookURL         string         `json:"webhook_url"`
}

// CPInfo is the cp part of RegisterResponse (guide §5.3).
type CPInfo struct {
	Keys          []CPKey  `json:"keys"`
	TLSClientSPKI []string `json:"tls_client_spki"`
}

// RegisterTunnel is the tunnel part of RegisterResponse (guide §5.3).
type RegisterTunnel struct {
	IP          string `json:"ip"`
	OverlayCIDR string `json:"overlay_cidr"`
	Mode        string `json:"mode"`
}

// Heartbeat is the body of POST /v1/heartbeat (guide §5.3).
type Heartbeat struct {
	AgentID           string               `json:"agent_id"`
	Time              time.Time            `json:"time"`
	Version           string               `json:"version"`
	UptimeS           int64                `json:"uptime_s"`
	AppliedGeneration int64                `json:"applied_generation"`
	ClockSkewMS       int64                `json:"clock_skew_ms"`
	Deployments       HeartbeatDeployments `json:"deployments"`
	Capacity          HeartbeatCapacity    `json:"capacity"`
	Tunnel            HeartbeatTunnel      `json:"tunnel"`
	Health            string               `json:"health"`
	DegradedReasons   []string             `json:"degraded_reasons"`
	// HostRestart is set while the host needs a restart (guide §18.6).
	HostRestart *HostRestart `json:"host_restart,omitempty"`
}

// HeartbeatDeployments is the deployments part of Heartbeat.
type HeartbeatDeployments struct {
	Total   int `json:"total"`
	Running int `json:"running"`
	// Degraded counts running deployments with a service down.
	Degraded int `json:"degraded,omitempty"`
}

// HeartbeatCapacity is the capacity part of Heartbeat.
type HeartbeatCapacity struct {
	MemoryFreeBytes   int64 `json:"memory_free_bytes"`
	CPUFreeMillicores int64 `json:"cpu_free_millicores"`
	DiskFreeBytes     int64 `json:"disk_free_bytes"`
	PortsFree         int   `json:"ports_free"`
}

// HeartbeatTunnel is the tunnel part of Heartbeat.
type HeartbeatTunnel struct {
	LastHandshake *time.Time `json:"last_handshake"`
}

// HeartbeatResponse is the response of POST /v1/heartbeat (guide §5.3).
type HeartbeatResponse struct {
	LatestGeneration *int64 `json:"latest_generation,omitempty"`
}
