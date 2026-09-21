// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"time"
)

// AgentInfo is the response of GET /agent/info (guide §10.1).
type AgentInfo struct {
	AgentID           string            `json:"agent_id"`
	Version           string            `json:"version"`
	APIVersions       []string          `json:"api_versions"`
	Time              time.Time         `json:"time"`
	UptimeS           int64             `json:"uptime_s"`
	Labels            map[string]string `json:"labels,omitempty"`
	PublicKeys        PublicKeys        `json:"public_keys"`
	Tunnel            TunnelInfo        `json:"tunnel"`
	Capabilities      map[string]bool   `json:"capabilities"`
	Features          []string          `json:"features"`
	Host              HostFacts         `json:"host"`
	AppliedGeneration int64             `json:"applied_generation"`
}

// PublicKeys is the agent's public key set (guide §5.3, §10.1). wg and
// tls_spki are omitempty: the rotate-key response carries only sign and
// enc (guide §10.6).
type PublicKeys struct {
	Sign    string `json:"sign"`               // Ed25519 identity key, base64
	Enc     string `json:"enc"`                // X25519 encryption key, base64
	WG      string `json:"wg,omitempty"`       // WireGuard public key, base64
	TLSSPKI string `json:"tls_spki,omitempty"` // sha256:<hex> of the API cert SPKI
}

// TunnelInfo is the tunnel part of AgentInfo (guide §10.1).
type TunnelInfo struct {
	Mode string `json:"mode"` // wireguard|direct
	IP   string `json:"ip"`
}

// HostFacts is the host part of AgentInfo and the facts of a registration
// (guide §5.3, §10.1). Fields absent in one place are omitempty.
type HostFacts struct {
	Hostname      string          `json:"hostname,omitempty"`
	PublicIPs     []string        `json:"public_ips,omitempty"`
	PrivateIPs    []string        `json:"private_ips,omitempty"`
	CPUCount      int             `json:"cpu_count,omitempty"`
	MemoryBytes   int64           `json:"memory_bytes,omitempty"`
	DiskBytes     int64           `json:"disk_bytes,omitempty"`
	OS            string          `json:"os,omitempty"`
	Kernel        string          `json:"kernel,omitempty"`
	Arch          string          `json:"arch,omitempty"`
	PodmanVersion string          `json:"podman_version,omitempty"`
	Provider      string          `json:"provider,omitempty"`
	Capabilities  map[string]bool `json:"capabilities,omitempty"`
}

// Health is the response of GET /agent/health (guide §10.2).
type Health struct {
	Status          string                 `json:"status"` // ok|degraded|failing
	Checks          map[string]HealthCheck `json:"checks"`
	DegradedReasons []string               `json:"degraded_reasons"`
}

// HealthCheck is one named check in Health (guide §10.2).
type HealthCheck struct {
	OK                bool       `json:"ok"`
	Version           string     `json:"version,omitempty"`
	Backend           string     `json:"backend,omitempty"`
	LastHandshake     *time.Time `json:"last_handshake,omitempty"`
	AppliedGeneration *int64     `json:"applied_generation,omitempty"`
	SkewMS            *int64     `json:"skew_ms,omitempty"`
}

// WireGuardStatus is the response of GET /agent/wireguard (guide §6.3).
type WireGuardStatus struct {
	Interface  string         `json:"interface"`
	TunnelIP   string         `json:"tunnel_ip"`
	MTU        int            `json:"mtu"`
	ListenPort int            `json:"listen_port"`
	Peers      []WGPeerStatus `json:"peers"`
}

// WGPeerStatus is one peer in WireGuardStatus (guide §6.3).
type WGPeerStatus struct {
	Name          string     `json:"name"`
	PublicKey     string     `json:"public_key"`
	TunnelIP      string     `json:"tunnel_ip"`
	API           bool       `json:"api,omitempty"`
	Endpoint      string     `json:"endpoint,omitempty"`
	LastHandshake *time.Time `json:"last_handshake,omitempty"`
	RxBytes       int64      `json:"rx_bytes"`
	TxBytes       int64      `json:"tx_bytes"`
}

// RotateKeyResponse is the response of POST /agent/rotate-key (guide
// §10.6).
type RotateKeyResponse struct {
	TLSSPKI     string     `json:"tls_spki"`
	PublicKeys  PublicKeys `json:"public_keys"`
	EffectiveAt time.Time  `json:"effective_at"`
}

// UpgradeRequest is the body of POST /agent/upgrade (guide §10.7).
type UpgradeRequest struct {
	Version        string `json:"version"`
	URL            string `json:"url"`
	SHA256         string `json:"sha256"`
	Signature      string `json:"signature"`
	AllowDowngrade bool   `json:"allow_downgrade,omitempty"`
}

// DecommissionRequest is the body of POST /agent/decommission (guide
// §10.8).
type DecommissionRequest struct {
	Confirm string `json:"confirm"`
}

// WebhooksRequest is the body of PUT /agent/webhooks (guide §10.5).
type WebhooksRequest struct {
	URL    string   `json:"url"`
	Events []string `json:"events,omitempty"` // default all
}

// ConfigApplied is the response of PUT /agent/network and PUT /agent/config
// (guide §10.3).
type ConfigApplied struct {
	AppliedGeneration int64 `json:"applied_generation"`
	Changed           bool  `json:"changed"`
}
