// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func wantReason(t *testing.T, err error, reason string) {
	t.Helper()
	var ie *InvalidConfigError
	if !errors.As(err, &ie) {
		t.Fatalf("error = %v, want InvalidConfigError", err)
	}
	if ie.Reason != reason {
		t.Fatalf("reason = %q, want %q", ie.Reason, reason)
	}
}

func TestRails_PeerOutsideAssignedOverlay(t *testing.T) {
	env := newTestEnv(t)
	raw := env.bundle(map[string]any{
		"proxy_groups": map[string]any{
			"default": []any{
				map[string]any{"name": "evil", "wg_public_key": strings.Repeat("A", 44), "tunnel_ip": "192.168.1.5"},
			},
		},
	})
	_, _, err := env.m.Apply(context.Background(), raw, "push")
	wantReason(t, err, ReasonPeerOutsideOverlay)
}

func TestRails_OverlayConflict(t *testing.T) {
	env := newTestEnv(t)
	raw := env.bundle(map[string]any{
		"overlay": map[string]any{"cidr": "10.99.0.0/16", "listen_port": 51820},
	})
	_, _, err := env.m.Apply(context.Background(), raw, "push")
	wantReason(t, err, ReasonOverlayConflict)
}

func TestRails_DirectBroadCIDRRejected(t *testing.T) {
	env := newTestEnv(t)
	raw := env.bundle(map[string]any{
		"data_path": "direct",
		"proxy_groups": map[string]any{
			"default": []any{map[string]any{"cidr": "0.0.0.0/0"}},
		},
	})
	_, _, err := env.m.Apply(context.Background(), raw, "push")
	wantReason(t, err, ReasonDirectBroadCIDR)
}

func TestRails_DirectBroadCIDRAllowedLocally(t *testing.T) {
	env := newTestEnv(t)
	env.m.Local.AllowBroadCIDRs = true
	raw := env.bundle(map[string]any{
		"data_path": "direct",
		"proxy_groups": map[string]any{
			"default": []any{map[string]any{"cidr": "0.0.0.0/0"}},
		},
	})
	if _, _, err := env.m.Apply(context.Background(), raw, "push"); err != nil {
		t.Fatalf("Apply: %v", err)
	}
}

func TestRails_DirectAPISourceBroadCIDRRejected(t *testing.T) {
	env := newTestEnv(t)
	raw := env.bundle(map[string]any{
		"data_path":   "direct",
		"api_sources": []any{map[string]any{"cidr": "::/0"}},
	})
	_, _, err := env.m.Apply(context.Background(), raw, "push")
	wantReason(t, err, ReasonDirectBroadCIDR)
}

func TestRails_ModeSwitchWireguardToDirectRefused(t *testing.T) {
	env := newTestEnv(t)
	// Apply a wireguard bundle first.
	if _, _, err := env.m.Apply(context.Background(), env.bundle(nil), "push"); err != nil {
		t.Fatalf("Apply wireguard: %v", err)
	}
	// Switch to direct without local allow_direct: refused.
	raw := env.bundle(map[string]any{
		"generation": 43,
		"data_path":  "direct",
		"proxy_groups": map[string]any{
			"default": []any{map[string]any{"cidr": "198.51.100.0/24"}},
		},
	})
	_, _, err := env.m.Apply(context.Background(), raw, "push")
	wantReason(t, err, ReasonModeSwitchRefused)
}

func TestRails_ModeSwitchDirectToWireguardAllowed(t *testing.T) {
	env := newTestEnv(t)
	env.m.Local.AllowDirect = true
	// Apply a direct bundle first.
	raw1 := env.bundle(map[string]any{
		"data_path": "direct",
		"proxy_groups": map[string]any{
			"default": []any{map[string]any{"cidr": "198.51.100.0/24"}},
		},
	})
	if _, _, err := env.m.Apply(context.Background(), raw1, "push"); err != nil {
		t.Fatalf("Apply direct: %v", err)
	}
	// Switch back to wireguard: always allowed.
	raw2 := env.bundle(map[string]any{"generation": 43})
	if _, _, err := env.m.Apply(context.Background(), raw2, "push"); err != nil {
		t.Fatalf("Apply wireguard: %v", err)
	}
}

func TestRails_EmptyGroupAllowsNothing(t *testing.T) {
	env := newTestEnv(t)
	raw := env.bundle(map[string]any{
		"proxy_groups": map[string]any{
			"default": []any{},
		},
	})
	if _, _, err := env.m.Apply(context.Background(), raw, "push"); err != nil {
		t.Fatalf("Apply: %v", err)
	}
}

func TestRails_GroupEntryLimit(t *testing.T) {
	env := newTestEnv(t)
	entries := make([]any, 0, maxGroupEntries+1)
	for i := 0; i < maxGroupEntries+1; i++ {
		entries = append(entries, map[string]any{
			"name": "p", "wg_public_key": strings.Repeat("A", 44), "tunnel_ip": "10.77.1.5",
		})
	}
	raw := env.bundle(map[string]any{"proxy_groups": map[string]any{"default": entries}})
	_, _, err := env.m.Apply(context.Background(), raw, "push")
	wantReason(t, err, ReasonMalformed)
}

func TestRails_GroupCountLimit(t *testing.T) {
	env := newTestEnv(t)
	groups := make(map[string]any, maxGroups+1)
	for i := 0; i < maxGroups+1; i++ {
		groups["g"+itoa(i)] = []any{
			map[string]any{"name": "p", "wg_public_key": strings.Repeat("A", 44), "tunnel_ip": "10.77.1.5"},
		}
	}
	raw := env.bundle(map[string]any{"proxy_groups": groups})
	_, _, err := env.m.Apply(context.Background(), raw, "push")
	wantReason(t, err, ReasonMalformed)
}

func TestRails_SignerMustRemainInCPKeys(t *testing.T) {
	env := newTestEnv(t)
	raw := env.bundle(map[string]any{
		"cp_keys": []any{
			map[string]any{"id": "mon", "ed25519": base64Std(env.monPub), "role": "read-only"},
		},
	})
	_, _, err := env.m.Apply(context.Background(), raw, "push")
	wantReason(t, err, ReasonSignerNotInKeys)
}

func TestRails_FeatureFlagIgnoredLocally(t *testing.T) {
	env := newTestEnv(t)
	env.m.Local.FeatureFlags = map[string]bool{"exec": false}
	raw := env.bundle(map[string]any{
		"feature_flags": map[string]any{"exec": true},
	})
	if _, _, err := env.m.Apply(context.Background(), raw, "push"); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	// The flag is reported once in the config.applied event.
	if len(env.events.events) != 1 {
		t.Fatalf("events = %d, want 1", len(env.events.events))
	}
	if !strings.Contains(string(env.events.events[0].Data), "ignored_flags") {
		t.Fatalf("event data missing ignored_flags: %s", env.events.events[0].Data)
	}
	if !strings.Contains(string(env.events.events[0].Data), `"exec"`) {
		t.Fatalf("event data missing the ignored flag: %s", env.events.events[0].Data)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
