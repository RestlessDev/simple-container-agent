// SPDX-License-Identifier: Apache-2.0

package agentapi

import (
	"context"
	"log/slog"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/capacity"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/wireguard"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Deps is what the agent endpoints need. Every field is a narrow
// interface so tests use fakes; task 38 wires the production
// implementations.
type Deps struct {
	State        *state.Store
	Identity     IdentityInfo
	Capacity     CapacitySource
	WG           WGStatus
	Health       HealthSource
	Logs         AgentLogs
	Rotator      KeyRotator
	Decommission Decommissioner
	Upgrader     Upgrader
	HostRestart  HostRestarter
	Features     FeatureSource
	Clock        sys.Clock
	Version      string
	Log          *slog.Logger
}

// IdentityInfo is the agent identity surface of GET /agent/info (guide
// §10.1). The production implementation is the identity package (task
// 08) plus host facts (task 32).
type IdentityInfo interface {
	AgentID() string
	PublicKeys() apitypes.PublicKeys
	Labels() map[string]string
	Tunnel() apitypes.TunnelInfo
	Host() apitypes.HostFacts
	AppliedGeneration() int64
	StartedAt() time.Time
}

// CapacitySource is the capacity snapshot surface of GET /agent/capacity
// (guide §14.1).
type CapacitySource interface {
	Snapshot(ctx context.Context) (capacity.Snapshot, error)
}

// WGStatus is the tunnel status surface of GET /agent/wireguard (guide
// §6.3). In direct mode the implementation returns a not_found error.
type WGStatus interface {
	Status(ctx context.Context) (wireguard.Status, error)
}

// HealthSource is the health surface of GET /agent/health (guide
// §10.2).
type HealthSource interface {
	Health(ctx context.Context) apitypes.Health
}

// AgentLogs is the log surface of GET /agent/logs (guide §10.4): the
// agent's own log file, addressed as container id "agent".
type AgentLogs interface {
	Logs(ctx context.Context, id string, o podman.LogOptions) (<-chan podman.LogLine, error)
}

// KeyRotator is the key-rotation surface of POST /agent/rotate-key
// (guide §10.6). Rotate returns the response and a swap callback; the
// handler writes and flushes the response before invoking the swap, so
// the new TLS certificate never goes live before the client has the
// new pin. The key generation and atomic swap logic lives in task 08.
type KeyRotator interface {
	Rotate(ctx context.Context) (apitypes.RotateKeyResponse, func(), error)
}

// Decommissioner is the decommission surface of POST /agent/decommission
// (guide §10.8). The wipe logic lives in task 38.
type Decommissioner interface {
	Decommission(ctx context.Context) (apitypes.Operation, error)
}

// Upgrader drives a self-update (guide §18.1). Upgrade validates the
// request synchronously (returning ErrInvalidRequest for a 400) and then
// starts an agent.upgrade operation, returning it (202 + Location). The
// production implementation (task 46) delegates to the selfupdate package
// with the reconciler paused and a watchdog owning rollback.
type Upgrader interface {
	Upgrade(ctx context.Context, req apitypes.UpgradeRequest) (apitypes.Operation, error)
}

// HostRestarter plans restarts of the host (guide §18.6). Schedule returns
// a coded error when no restart is planned or the time is not allowed.
type HostRestarter interface {
	Status(ctx context.Context) (apitypes.HostRestart, error)
	Schedule(ctx context.Context, at time.Time) (apitypes.HostRestart, error)
}

// FeatureSource reports the feature flags and capabilities of
// GET /agent/info (guide §10.1) and the exec gate (guide §11.6).
type FeatureSource interface {
	Exec() bool
	Features() []string
	Capabilities() map[string]bool
}

// Register wires the agent endpoints onto the server. The endpoints
// not listed here are registered elsewhere: PUT /agent/network and
// PUT /agent/config (task 37), PUT /agent/backup-targets (task 44),
// PUT /agent/webhooks (task 35), and GET /operations/{id} (task 11).
func Register(s *apiserver.Server, d Deps) {
	h := &handlers{d: d}
	s.HandleFunc("GET /v1/agent/info", h.info, apiserver.ServeWhenNotReady())
	s.HandleFunc("GET /v1/agent/health", h.health, apiserver.ServeWhenNotReady())
	s.HandleFunc("GET /v1/agent/capacity", h.capacity)
	s.HandleFunc("GET /v1/agent/wireguard", h.wireguard)
	s.HandleFunc("GET /v1/agent/logs", h.logs, apiserver.RequireRole(sign.RoleAdmin), apiserver.Streaming())
	s.HandleFunc("POST /v1/agent/rotate-key", h.rotateKey)
	s.HandleFunc("POST /v1/agent/decommission", h.decommission)
	s.HandleFunc("POST /v1/agent/upgrade", h.upgrade, apiserver.RequireRole(sign.RoleAdmin))
	s.HandleFunc("GET /v1/agent/host-restart", h.getHostRestart)
	s.HandleFunc("PUT /v1/agent/host-restart", h.putHostRestart, apiserver.RequireRole(sign.RoleAdmin))
	s.HandleFunc("PUT /v1/agent/webhooks", h.putWebhooks, apiserver.RequireRole(sign.RoleAdmin))
}
