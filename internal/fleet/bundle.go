// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/netip"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/events"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/wireguard"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// LocalConfig is the local settings the safety rails read (guide §17.4:
// local settings win; config.yaml is non-overridable by the CP). The
// wiring (task 38) builds it from the agent config.
type LocalConfig struct {
	AllowBroadCIDRs bool            // firewall.allow_broad_cidrs
	AllowDirect     bool            // wireguard.allow_direct
	FeatureFlags    map[string]bool // locally allowed feature flags (e.g. exec)
	WGInterface     string
	WGListenPort    int
}

// WGManager reconfigures the WireGuard peers (task 30).
type WGManager interface {
	Reconfigure(ctx context.Context, cfg wireguard.Config) error
}

// FirewallApplier applies the firewall model (task 29).
type FirewallApplier interface {
	Apply(ctx context.Context) error
}

// EventPublisher emits the config.applied event.
type EventPublisher interface {
	Publish(events.Event)
}

// IdentitySource reads the registration identity (assigned tunnel IP
// and overlay CIDR).
type IdentitySource interface {
	Get(ctx context.Context) (state.Identity, bool, error)
}

// WGKeySource supplies the WireGuard private key (raw 32 bytes; the
// identity package holds it in memory).
type WGKeySource func() [32]byte

// Resolver resolves direct-mode {host} entries (guide §17.1).
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// Manager applies signed fleet-config bundles atomically behind the
// local safety rails, by push (PUT /v1/agent/config, PUT
// /v1/agent/network) or pull (task 36's ConfigPuller). It also applies
// cp_keys and cp_tls_client_spki to the KeySet and TLS pin set (guide
// §18.3 rotation) and implements firewall.GroupSource (task 29).
type Manager struct {
	Store    *Store
	Keys     *sign.KeySet
	Pins     *PinSet
	WG       WGManager
	Firewall FirewallApplier
	Events   EventPublisher
	Clock    sys.Clock
	Log      *slog.Logger
	Local    LocalConfig
	Resolver Resolver
	Identity IdentitySource
	WGKey    WGKeySource

	// OnHeartbeatInterval, OnWebhookURL and OnMetricsURL update the
	// heartbeat, webhook and metrics-push components through small
	// callbacks; they must never block.
	OnHeartbeatInterval func(time.Duration)
	OnWebhookURL        func(string)
	OnMetricsURL        func(*string)
	// OnBackupTargets receives the bundle's backup_targets (guide §16.1:
	// targets are deliverable fleet-wide); nil or empty is ignored.
	OnBackupTargets func(map[string]apitypes.BackupTarget)

	// resolver caches direct-mode host resolutions (60 s re-resolve,
	// last-known addresses kept up to 24 h when resolution fails).
	resolver *hostResolver
}

// NewManager builds a fleet config manager.
func NewManager(m *Manager) *Manager {
	if m.Log == nil {
		m.Log = slog.Default()
	}
	m.resolver = newHostResolver(m.Resolver, m.Clock, m.Log)
	return m
}

// Generation returns the applied generation (0 when none).
func (m *Manager) Generation(ctx context.Context) int64 {
	n, err := m.Store.Generation(ctx)
	if err != nil {
		m.Log.Warn("fleet: read generation", "err", err)
		return 0
	}
	return n
}

// MinAgentVersion returns the applied bundle's min_agent_version ("" when
// none is applied or the field is empty).
func (m *Manager) MinAgentVersion(ctx context.Context) string {
	raw, ok, err := m.Store.Bundle(ctx)
	if err != nil || !ok {
		return ""
	}
	var b struct {
		MinAgentVersion string `json:"min_agent_version"`
	}
	if json.Unmarshal(raw, &b) != nil {
		return ""
	}
	return b.MinAgentVersion
}

// FeatureFlags returns the applied bundle's feature_flags (nil when no
// bundle is applied). Callers combine them with the local settings: a
// flag counts only where the operator allowed it locally.
func (m *Manager) FeatureFlags(ctx context.Context) map[string]bool {
	raw, ok, err := m.Store.Bundle(ctx)
	if err != nil || !ok {
		return nil
	}
	var b struct {
		FeatureFlags map[string]bool `json:"feature_flags"`
	}
	if json.Unmarshal(raw, &b) != nil {
		return nil
	}
	return b.FeatureFlags
}

// HostRestarts returns the applied bundle's host_restarts policy, nil when
// none is applied or it sets none (guide §18.6).
func (m *Manager) HostRestarts(ctx context.Context) *apitypes.HostRestartPolicy {
	raw, ok, err := m.Store.Bundle(ctx)
	if err != nil || !ok {
		return nil
	}
	var b struct {
		HostRestarts *apitypes.HostRestartPolicy `json:"host_restarts"`
	}
	if json.Unmarshal(raw, &b) != nil {
		return nil
	}
	return b.HostRestarts
}

// assignedOverlay returns the overlay CIDR the agent was assigned at
// registration (guide §17.4 rail 2).
func (m *Manager) assignedOverlay(ctx context.Context) (netip.Prefix, error) {
	id, ok, err := m.Identity.Get(ctx)
	if err != nil {
		return netip.Prefix{}, err
	}
	if !ok {
		return netip.Prefix{}, errNotRegistered
	}
	if id.OverlayCIDR == "" {
		return netip.Prefix{}, errNotRegistered
	}
	return netip.ParsePrefix(id.OverlayCIDR)
}

// assignedTunnelIP returns the tunnel IP assigned at registration.
func (m *Manager) assignedTunnelIP(ctx context.Context) (netip.Addr, error) {
	id, ok, err := m.Identity.Get(ctx)
	if err != nil {
		return netip.Addr{}, err
	}
	if !ok {
		return netip.Addr{}, errNotRegistered
	}
	return netip.ParseAddr(id.TunnelIP)
}
