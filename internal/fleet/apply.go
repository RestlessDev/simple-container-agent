// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/events"
	"github.com/RestlessDev/simple-container-agent/internal/secret"
	"github.com/RestlessDev/simple-container-agent/internal/wireguard"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Apply verifies and atomically applies a signed bundle (guide §17.4).
// source is register|pull|push (reported in the config.applied event).
// It returns the applied generation and whether anything changed.
//
// Errors: *InvalidConfigError (422 invalid_config, details.reason),
// *StaleGenerationError (409 stale_generation, details.applied_generation),
// or a transport/storage error. On any rejection the previous config
// stays in force.
func (m *Manager) Apply(ctx context.Context, raw []byte, source string) (int64, bool, error) {
	b, err := apitypes.ParseSignedBundle(raw)
	if err != nil {
		return 0, false, &InvalidConfigError{Reason: ReasonMalformed}
	}
	if err := Verify(b, m.Keys); err != nil {
		return 0, false, &InvalidConfigError{Reason: verifyReason(err)}
	}
	if err := m.checkRails(ctx, b); err != nil {
		return 0, false, err
	}
	applied := m.Generation(ctx)
	if b.Generation < applied {
		return applied, false, &StaleGenerationError{Applied: applied}
	}
	if b.Generation == applied {
		cur, ok, err := m.Store.Bundle(ctx)
		if err != nil {
			return 0, false, err
		}
		if ok {
			curB, err := apitypes.ParseSignedBundle(cur)
			if err == nil {
				c1, err1 := Canonical(curB)
				c2, err2 := Canonical(b)
				if err1 == nil && err2 == nil && bytes.Equal(c1, c2) {
					return applied, false, nil // idempotent no-op
				}
			}
		}
		return applied, false, &StaleGenerationError{Applied: applied}
	}
	if err := m.applyNew(ctx, b, raw, source); err != nil {
		return 0, false, err
	}
	return b.Generation, true, nil
}

// ApplyNetworkOnly applies only proxy_groups, api_sources and
// generation (guide §10.3 PUT /v1/agent/network); the signature is
// still verified over the entire bundle.
func (m *Manager) ApplyNetworkOnly(ctx context.Context, raw []byte) (int64, bool, error) {
	b, err := apitypes.ParseSignedBundle(raw)
	if err != nil {
		return 0, false, &InvalidConfigError{Reason: ReasonMalformed}
	}
	if err := Verify(b, m.Keys); err != nil {
		return 0, false, &InvalidConfigError{Reason: verifyReason(err)}
	}
	// Rails still apply to the network parts (peers, api_sources, mode).
	if err := m.checkRails(ctx, b); err != nil {
		return 0, false, err
	}
	applied := m.Generation(ctx)
	if b.Generation < applied {
		return applied, false, &StaleGenerationError{Applied: applied}
	}
	if b.Generation == applied {
		return applied, false, nil
	}
	// Merge: keep the current bundle's non-network fields, take the new
	// generation, proxy_groups and api_sources.
	cur, ok, err := m.Store.Bundle(ctx)
	if err != nil {
		return 0, false, err
	}
	merged := b
	if ok {
		curB, err := apitypes.ParseSignedBundle(cur)
		if err != nil {
			return 0, false, &InvalidConfigError{Reason: ReasonMalformed}
		}
		merged.CPKeys = curB.CPKeys
		merged.CPTLSClientSPKI = curB.CPTLSClientSPKI
		merged.DataPath = curB.DataPath
		merged.Overlay = curB.Overlay
		merged.CoreEndpoint = curB.CoreEndpoint
		merged.HeartbeatIntervalS = curB.HeartbeatIntervalS
		merged.MinAgentVersion = curB.MinAgentVersion
		merged.WebhookURL = curB.WebhookURL
		merged.MetricsURL = curB.MetricsURL
		merged.BackupTargets = curB.BackupTargets
		merged.FeatureFlags = curB.FeatureFlags
		merged.HostRestarts = curB.HostRestarts
	}
	mergedRaw, err := json.Marshal(merged)
	if err != nil {
		return 0, false, err
	}
	if err := m.applyNew(ctx, merged, mergedRaw, "push"); err != nil {
		return 0, false, err
	}
	return merged.Generation, true, nil
}

// applyNew performs the atomic apply: persist (keep previous), apply
// WireGuard peers and the firewall, swap keys and pins, notify the
// subscribed components)Skip, then emit the config.applied event. On any
// failure after persist the previous generation is restored.
func (m *Manager) applyNew(ctx context.Context, b apitypes.SignedBundle, raw []byte, source string) error {
	if err := m.Store.Commit(ctx, raw, b.Generation); err != nil {
		return err
	}
	rollback := func() {
		m.rollback(ctx)
	}
	if b.DataPath == "wireguard" {
		cfg, err := m.wgConfig(ctx, b)
		if err != nil {
			rollback()
			return &InvalidConfigError{Reason: ReasonApplyFailed}
		}
		if err := m.WG.Reconfigure(ctx, cfg); err != nil {
			m.Log.Warn("fleet: wireguard reconfigure", "err", err)
			rollback()
			return &InvalidConfigError{Reason: ReasonApplyFailed}
		}
	}
	if err := m.Firewall.Apply(ctx); err != nil {
		m.Log.Warn("fleet: firewall apply", "err", err)
		rollback()
		return &InvalidConfigError{Reason: ReasonApplyFailed}
	}
	m.swapKeys(b)
	m.notify(b)
	ignored := m.checkFeatureFlags(b)
	m.emitApplied(b.Generation, source, ignored)
	return nil
}

// rollback restores the previous generation after a failed apply
// (guide §17.4 rail 8): the previous bundle becomes the applied one and
// the firewall and WireGuard peers are re-applied from it (best
// effort).
func (m *Manager) rollback(ctx context.Context) {
	prev, ok, err := m.Store.Previous(ctx)
	if err != nil {
		m.Log.Error("fleet: rollback: read the previous bundle", "err", err)
		return
	}
	if err := m.Store.RestorePrevious(ctx); err != nil {
		m.Log.Error("fleet: rollback: restore", "err", err)
		return
	}
	if ok {
		if prevB, err := apitypes.ParseSignedBundle(prev); err == nil && prevB.DataPath == "wireguard" {
			if cfg, err := m.wgConfig(ctx, prevB); err == nil {
				_ = m.WG.Reconfigure(ctx, cfg)
			}
		}
	}
	_ = m.Firewall.Apply(ctx)
}

// swapKeys replaces the CP key set and TLS client pin set wholesale
// (guide §18.3 rotation: this is how rotation removes an old key).
func (m *Manager) swapKeys(b apitypes.SignedBundle) {
	keys := make([]sign.PinnedKey, 0, len(b.CPKeys))
	for _, k := range b.CPKeys {
		pub, err := base64.StdEncoding.DecodeString(k.Ed25519)
		if err != nil {
			m.Log.Warn("fleet: decode cp key", "id", k.ID, "err", err)
			continue
		}
		role, err := sign.ParseRole(k.Role)
		if err != nil {
			m.Log.Warn("fleet: parse cp key role", "id", k.ID, "err", err)
			continue
		}
		keys = append(keys, sign.PinnedKey{ID: k.ID, Pub: pub, Role: role})
	}
	m.Keys.Replace(keys)
	m.Pins.Replace(b.CPTLSClientSPKI)
}

// notify updates the heartbeat interval, webhook URL and metrics URL
// components through the small callbacks (never blocking).
func (m *Manager) notify(b apitypes.SignedBundle) {
	if m.OnHeartbeatInterval != nil && b.HeartbeatIntervalS > 0 {
		m.OnHeartbeatInterval(time.Duration(b.HeartbeatIntervalS) * time.Second)
	}
	if m.OnWebhookURL != nil {
		m.OnWebhookURL(b.WebhookURL)
	}
	if m.OnMetricsURL != nil {
		m.OnMetricsURL(b.MetricsURL)
	}
	if m.OnBackupTargets != nil && len(b.BackupTargets) > 0 {
		m.OnBackupTargets(b.BackupTargets)
	}
}

// emitApplied publishes the config.applied event (guide §15.3).
func (m *Manager) emitApplied(generation int64, source string, ignored []string) {
	data, err := json.Marshal(map[string]any{
		"generation":    generation,
		"source":        source,
		"ignored_flags": ignored,
	})
	if err != nil {
		return
	}
	m.Events.Publish(events.Event{Type: apitypes.EventConfigApplied, Data: data})
}

// wgConfig builds the WireGuard configuration from the bundle and the
// registration identity (assigned tunnel IP and overlay).
func (m *Manager) wgConfig(ctx context.Context, b apitypes.SignedBundle) (wireguard.Config, error) {
	id, ok, err := m.Identity.Get(ctx)
	if err != nil {
		return wireguard.Config{}, err
	}
	if !ok {
		return wireguard.Config{}, errNotRegistered
	}
	tunnelIP, err := netip.ParseAddr(id.TunnelIP)
	if err != nil {
		return wireguard.Config{}, err
	}
	overlay, err := netip.ParsePrefix(id.OverlayCIDR)
	if err != nil {
		return wireguard.Config{}, err
	}
	var wgPriv [32]byte
	if m.WGKey != nil {
		wgPriv = m.WGKey()
	}
	cfg := wireguard.Config{
		Interface:  m.Local.WGInterface,
		PrivateKey: secret.String(base64.StdEncoding.EncodeToString(wgPriv[:])),
		Address:    netip.PrefixFrom(tunnelIP, 32),
		Overlay:    overlay,
		ListenPort: m.Local.WGListenPort,
	}
	for _, entries := range b.ProxyGroups {
		for _, e := range entries {
			if e.TunnelIP == "" {
				continue
			}
			ip, err := netip.ParseAddr(e.TunnelIP)
			if err != nil {
				continue
			}
			cfg.Peers = append(cfg.Peers, wireguard.PeerConfig{
				Name:      e.Name,
				PublicKey: e.WGPublicKey,
				TunnelIP:  ip,
				API:       e.API,
				Endpoint:  b.CoreEndpoint,
				Keepalive: 25 * time.Second,
			})
		}
	}
	return cfg, nil
}

// verifyReason maps a Verify error onto the details.reason value.
func verifyReason(err error) string {
	var unknown *unknownKeyError
	if errors.As(err, &unknown) {
		return ReasonUnknownKey
	}
	return ReasonSignature
}
