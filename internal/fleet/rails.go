// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Safety-rail limits (guide §17.4 rail 7).
const (
	maxGroupEntries = 512
	maxGroups       = 64
	maxBundleBytes  = 1 << 20 // 1 MiB
)

// Rail reasons reported in details.reason of 422 invalid_config
// (guide §10.3).
const (
	ReasonSignature          = "signature"
	ReasonUnknownKey         = "unknown_key"
	ReasonPeerOutsideOverlay = "peer_outside_overlay"
	ReasonDirectBroadCIDR    = "direct_broad_cidr"
	ReasonModeSwitchRefused  = "mode_switch_refused"
	ReasonOverlayConflict    = "overlay_conflict"
	ReasonMalformed          = "malformed"
	ReasonApplyFailed        = "apply_failed"
	ReasonSignerNotInKeys    = "signer_not_in_keys"
)

// InvalidConfigError is a 422 invalid_config rejection; Reason is the
// details.reason value.
type InvalidConfigError struct{ Reason string }

func (e *InvalidConfigError) Error() string { return "fleet: invalid config: " + e.Reason }

// StaleGenerationError is a 409 stale_generation rejection.
type StaleGenerationError struct{ Applied int64 }

func (e *StaleGenerationError) Error() string {
	return fmt.Sprintf("fleet: stale generation (applied %d)", e.Applied)
}

// errNotRegistered is returned when the agent has no registration.
var errNotRegistered = errors.New("fleet: agent not registered")

// checkRails validates a bundle against the local safety rails (guide
// §17.4). It returns an *InvalidConfigError with the details.reason on
// rejection; the previous config stays in force.
func (m *Manager) checkRails(ctx context.Context, b apitypes.SignedBundle) error {
	if len(b.Raw) > maxBundleBytes {
		return &InvalidConfigError{Reason: ReasonMalformed}
	}
	if len(b.ProxyGroups) > maxGroups {
		return &InvalidConfigError{Reason: ReasonMalformed}
	}
	for name, entries := range b.ProxyGroups {
		if len(entries) > maxGroupEntries {
			return &InvalidConfigError{Reason: ReasonMalformed}
		}
		if len(entries) == 0 {
			// Rail 5: an empty group allows nothing and is valid (fail
			// closed); never treated as "allow all".
			continue
		}
		for _, e := range entries {
			if err := e.Validate(); err != nil {
				return &InvalidConfigError{Reason: ReasonMalformed}
			}
		}
		_ = name
	}
	if b.HostRestarts != nil && b.HostRestarts.Validate() != nil {
		return &InvalidConfigError{Reason: ReasonMalformed}
	}
	// Rail 9: the signer must remain in cp_keys so the CP cannot lock
	// itself out mid-rotation.
	found := false
	for _, k := range b.CPKeys {
		if k.ID == b.SignedBy {
			found = true
			break
		}
	}
	if !found {
		return &InvalidConfigError{Reason: ReasonSignerNotInKeys}
	}
	switch b.DataPath {
	case "wireguard":
		return m.checkWireguardRails(ctx, b)
	case "direct":
		return m.checkDirectRails(ctx, b)
	default:
		return &InvalidConfigError{Reason: ReasonMalformed}
	}
}

// checkWireguardRails enforces rails 1, 2 and 4 for wireguard mode.
func (m *Manager) checkWireguardRails(ctx context.Context, b apitypes.SignedBundle) error {
	assigned, err := m.assignedOverlay(ctx)
	if err != nil {
		return &InvalidConfigError{Reason: ReasonMalformed}
	}
	// Rail 2: a bundle that changes the assigned overlay is rejected.
	if b.Overlay.CIDR != "" {
		bundleOverlay, err := netip.ParsePrefix(b.Overlay.CIDR)
		if err != nil {
			return &InvalidConfigError{Reason: ReasonMalformed}
		}
		if bundleOverlay != assigned {
			return &InvalidConfigError{Reason: ReasonOverlayConflict}
		}
	}
	// Rail 2: every proxy-group peer tunnel_ip must lie inside the
	// assigned overlay.
	for _, entries := range b.ProxyGroups {
		for _, e := range entries {
			if e.TunnelIP == "" {
				continue // direct-mode entry in a wireguard bundle: malformed
			}
			ip, err := netip.ParseAddr(e.TunnelIP)
			if err != nil {
				return &InvalidConfigError{Reason: ReasonMalformed}
			}
			if !assigned.Contains(ip) {
				return &InvalidConfigError{Reason: ReasonPeerOutsideOverlay}
			}
		}
	}
	// Rail 4: wireguard -> direct needs local wireguard.allow_direct
	// (checked against the CURRENT applied mode).
	cur, ok, err := m.Store.Bundle(ctx)
	if err != nil {
		return &InvalidConfigError{Reason: ReasonMalformed}
	}
	if ok {
		curBundle, err := apitypes.ParseSignedBundle(cur)
		if err != nil {
			return &InvalidConfigError{Reason: ReasonMalformed}
		}
		if curBundle.DataPath == "direct" && !m.Local.AllowDirect {
			return &InvalidConfigError{Reason: ReasonModeSwitchRefused}
		}
	}
	return nil
}

// checkDirectRails enforces rails 3 and 4 for direct mode.
func (m *Manager) checkDirectRails(ctx context.Context, b apitypes.SignedBundle) error {
	// Rail 3: reject 0.0.0.0/0, ::/0 and any prefix broader than /16
	// (IPv4) or /48 (IPv6) in groups and api_sources unless local
	// firewall.allow_broad_cidrs.
	check := func(p netip.Prefix) error {
		if p.Bits() == 0 {
			return &InvalidConfigError{Reason: ReasonDirectBroadCIDR}
		}
		if p.Addr().Is4() && p.Bits() < 16 {
			return &InvalidConfigError{Reason: ReasonDirectBroadCIDR}
		}
		if p.Addr().Is6() && p.Bits() < 48 {
			return &InvalidConfigError{Reason: ReasonDirectBroadCIDR}
		}
		return nil
	}
	if !m.Local.AllowBroadCIDRs {
		for _, entries := range b.ProxyGroups {
			for _, e := range entries {
				if e.CIDR != "" {
					p, err := netip.ParsePrefix(e.CIDR)
					if err != nil {
						return &InvalidConfigError{Reason: ReasonMalformed}
					}
					if err := check(p); err != nil {
						return err
					}
				}
			}
		}
		for _, src := range b.APISources {
			p, err := netip.ParsePrefix(src.CIDR)
			if err != nil {
				return &InvalidConfigError{Reason: ReasonMalformed}
			}
			if err := check(p); err != nil {
				return err
			}
		}
	}
	// Rail 4: direct -> wireguard is always allowed; wireguard -> direct
	// needs local wireguard.allow_direct.
	cur, ok, err := m.Store.Bundle(ctx)
	if err != nil {
		return &InvalidConfigError{Reason: ReasonMalformed}
	}
	if ok {
		curBundle, err := apitypes.ParseSignedBundle(cur)
		if err != nil {
			return &InvalidConfigError{Reason: ReasonMalformed}
		}
		if curBundle.DataPath == "wireguard" && !m.Local.AllowDirect {
			return &InvalidConfigError{Reason: ReasonModeSwitchRefused}
		}
	}
	return nil
}

// checkFeatureFlags bounds the bundle's feature flags by the local
// settings (rail 6): a flag enabled by the CP but forbidden locally is
// ignored and reported in ignoredFlags; a flag the local settings
// enable can be turned off by the CP.
func (m *Manager) checkFeatureFlags(b apitypes.SignedBundle) (ignored []string) {
	for flag, enabled := range b.FeatureFlags {
		if enabled && !m.Local.FeatureFlags[flag] {
			ignored = append(ignored, flag)
		}
	}
	return ignored
}
