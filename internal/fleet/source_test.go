// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/firewall"
)

func TestGroups_WireguardMode(t *testing.T) {
	env := newTestEnv(t)
	raw := env.bundle(map[string]any{
		"proxy_groups": map[string]any{
			"default": []any{
				map[string]any{"name": "core-1", "wg_public_key": strings.Repeat("A", 44), "tunnel_ip": "10.77.1.5", "api": true},
				map[string]any{"name": "core-2", "wg_public_key": strings.Repeat("B", 44), "tunnel_ip": "10.77.1.6"},
			},
			"eu-edge": []any{
				map[string]any{"name": "edge-1", "wg_public_key": strings.Repeat("C", 44), "tunnel_ip": "10.77.2.5"},
			},
		},
	})
	if _, _, err := env.m.Apply(context.Background(), raw, "push"); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	fn, err := env.m.Groups(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if fn.Mode != "wireguard" {
		t.Fatalf("mode = %q", fn.Mode)
	}
	if len(fn.Groups) != 2 {
		t.Fatalf("groups = %d, want 2", len(fn.Groups))
	}
	if fn.Groups[0].Name != "default" || len(fn.Groups[0].Members) != 2 {
		t.Fatalf("default group = %+v", fn.Groups[0])
	}
	if fn.Groups[0].Members[0].Prefix != netip.MustParsePrefix("10.77.1.5/32") {
		t.Fatalf("member 0 = %+v", fn.Groups[0].Members[0])
	}
	// API is reachable only from peers with api:true.
	if len(fn.APIAllowed) != 1 || fn.APIAllowed[0] != netip.MustParsePrefix("10.77.1.5/32") {
		t.Fatalf("api_allowed = %v", fn.APIAllowed)
	}
}

func TestGroups_DirectModeResolvesHosts(t *testing.T) {
	env := newTestEnv(t)
	env.resolver.results["db.example.com"] = []string{"198.51.100.10", "198.51.100.11"}
	raw := env.bundle(map[string]any{
		"data_path": "direct",
		"proxy_groups": map[string]any{
			"default": []any{
				map[string]any{"cidr": "198.51.100.0/24"},
				map[string]any{"host": "db.example.com"},
			},
		},
		"api_sources": []any{map[string]any{"cidr": "203.0.113.0/24"}},
	})
	if _, _, err := env.m.Apply(context.Background(), raw, "push"); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	fn, err := env.m.Groups(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if fn.Mode != "direct" {
		t.Fatalf("mode = %q", fn.Mode)
	}
	members := fn.Groups[0].Members
	if len(members) != 3 {
		t.Fatalf("members = %d, want 3 (cidr + 2 host addrs): %+v", len(members), members)
	}
	if members[0].Prefix != netip.MustParsePrefix("198.51.100.0/24") {
		t.Fatalf("member 0 = %+v", members[0])
	}
	if members[1].Prefix != netip.MustParsePrefix("198.51.100.10/32") {
		t.Fatalf("member 1 = %+v", members[1])
	}
	if len(fn.APIAllowed) != 1 || fn.APIAllowed[0] != netip.MustParsePrefix("203.0.113.0/24") {
		t.Fatalf("api_allowed = %v", fn.APIAllowed)
	}
}

func TestGroups_EmptyGroupAllowsNothing(t *testing.T) {
	env := newTestEnv(t)
	raw := env.bundle(map[string]any{
		"proxy_groups": map[string]any{"default": []any{}},
	})
	if _, _, err := env.m.Apply(context.Background(), raw, "push"); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	fn, err := env.m.Groups(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(fn.Groups) != 1 || len(fn.Groups[0].Members) != 0 {
		t.Fatalf("groups = %+v, want one empty group", fn.Groups)
	}
}

func TestGroups_NoBundleApplied(t *testing.T) {
	env := newTestEnv(t)
	fn, err := env.m.Groups(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if fn.Mode != "" || len(fn.Groups) != 0 {
		t.Fatalf("groups = %+v, want empty", fn)
	}
}

var _ = firewall.FleetNetwork{}
