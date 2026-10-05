// SPDX-License-Identifier: Apache-2.0

package cpkit

import (
	"context"
	"crypto/ed25519"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// AgentStore is the control plane's record of registered agents. The
// concrete implementation lives in the CP; cpkit defines the seam.
type AgentStore interface {
	// Get returns the agent's record by agent_id. ok is false for an
	// unknown agent.
	Get(ctx context.Context, agentID string) (AgentRecord, bool, error)
	// GetByMachineID returns the agent's record by machine_id. ok is false
	// if no agent with that machine_id is registered.
	GetByMachineID(ctx context.Context, machineID string) (AgentRecord, bool, error)
	// Put stores or updates the agent's record.
	Put(ctx context.Context, rec AgentRecord) error
	// RecordHeartbeat stores a heartbeat.
	RecordHeartbeat(ctx context.Context, agentID string, hb apitypes.Heartbeat) error
}

// AgentRecord is one registered agent.
type AgentRecord struct {
	AgentID       string
	MachineID     string
	SignKey       ed25519.PublicKey
	EncKey        []byte
	WGPublicKey   string
	TLSSPKI       string
	TunnelIP      string
	Labels        map[string]string
	Version       string
	RegisteredAt  time.Time
	LastHeartbeat *apitypes.Heartbeat
}

// AllocStore persists overlay address allocations so a restarted CP hands
// the same address back to the same agent.
type AllocStore interface {
	// Get returns the address allocated to agentID, if any.
	Get(ctx context.Context, agentID string) (string, bool, error)
	// Set records the address for agentID.
	Set(ctx context.Context, agentID, addr string) error
	// Release removes the allocation for agentID.
	Release(ctx context.Context, agentID string) error
	// All returns all current allocations (agentID -> addr).
	All(ctx context.Context) (map[string]string, error)
}

// ConfigProvider supplies the current signed fleet-config bundle for an
// agent (guide §17.1).
type ConfigProvider interface {
	// Config returns the current signed bundle for agentID. ok is false for
	// an unknown agent.
	Config(ctx context.Context, agentID string) (apitypes.SignedBundle, bool, error)
}

// CPIdentity is the control plane's own identity handed to agents at
// registration (guide §5.3): its signing keys and the TLS client SPKI pins
// agents must present.
type CPIdentity struct {
	Keys          []apitypes.CPKey
	TLSClientSPKI []string
}
