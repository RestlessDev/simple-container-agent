// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/events"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/internal/wireguard"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// fakeWG records Reconfigure calls.
type fakeWG struct {
	cfgs []wireguard.Config
	err  error
}

func (f *fakeWG) Reconfigure(_ context.Context, cfg wireguard.Config) error {
	f.cfgs = append(f.cfgs, cfg)
	return f.err
}

// fakeFirewall records Apply calls.
type fakeFirewall struct {
	calls int
	err   error
}

func (f *fakeFirewall) Apply(context.Context) error {
	f.calls++
	return f.err
}

// fakeEvents records published events.
type fakeEvents struct {
	events []events.Event
}

func (f *fakeEvents) Publish(e events.Event) { f.events = append(f.events, e) }

// fakeIdentity serves a registration identity.
type fakeIdentity struct {
	id state.Identity
	ok bool
}

func (f *fakeIdentity) Get(context.Context) (state.Identity, bool, error) {
	return f.id, f.ok, nil
}

// fakeResolver resolves hosts from a map.
type fakeResolver struct {
	results map[string][]string
	err     error
}

func (f *fakeResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.results[host], nil
}

// testEnv is a fully wired fleet Manager over fakes.
type testEnv struct {
	t        *testing.T
	clk      *sys.FakeClock
	keys     *sign.KeySet
	pins     *PinSet
	wg       *fakeWG
	fw       *fakeFirewall
	events   *fakeEvents
	identity *fakeIdentity
	resolver *fakeResolver
	m        *Manager
	store    *Store
	admin    ed25519.PrivateKey
	adminID  string
	monPriv  ed25519.PrivateKey
	adminPub ed25519.PublicKey
	monPub   ed25519.PublicKey
}

// newTestEnv builds a Manager with a fresh state store,Skip a KeySet
// holding one admin key (k1) and one read-only key (mon), and fakes.
func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	adminPub, adminPriv, _ := ed25519.GenerateKey(rand.Reader)
	monPub, monPriv, _ := ed25519.GenerateKey(rand.Reader)
	keys := sign.NewKeySet(
		sign.PinnedKey{ID: "k1", Pub: adminPub, Role: sign.RoleAdmin},
		sign.PinnedKey{ID: "mon", Pub: monPub, Role: sign.RoleReadOnly},
	)
	env := &testEnv{
		t:        t,
		clk:      clk,
		keys:     keys,
		pins:     NewPinSet(nil),
		wg:       &fakeWG{},
		fw:       &fakeFirewall{},
		events:   &fakeEvents{},
		identity: &fakeIdentity{ok: true},
		resolver: &fakeResolver{results: map[string][]string{}},
		admin:    adminPriv,
		adminID:  "k1",
		monPriv:  monPriv,
		adminPub: adminPub,
		monPub:   monPub,
	}
	env.store = NewStore(testutil.TempStore(t))
	env.m = NewManager(&Manager{
		Store:    env.store,
		Keys:     keys,
		Pins:     env.pins,
		WG:       env.wg,
		Firewall: env.fw,
		Events:   env.events,
		Clock:    clk,
		Log:      testLogger(),
		Local: LocalConfig{
			AllowBroadCIDRs: false,
			AllowDirect:     false,
			FeatureFlags:    map[string]bool{"exec": true},
			WGInterface:     "wg-sca",
			WGListenPort:    51820,
		},
		Resolver: env.resolver,
		Identity: env.identity,
		WGKey:    func() [32]byte { return [32]byte{1, 2, 3} },
	})
	env.identity.id = state.Identity{
		AgentID:     "agt_01HZXK3M9P",
		TunnelIP:    "10.77.0.7",
		OverlayCIDR: "10.77.0.0/16",
	}
	return env
}

// bundle builds a signed bundle. Fields default to a valid wireguard
// bundle; overrides are applied before signing.
func (e *testEnv) bundle(overrides map[string]any) []byte {
	e.t.Helper()
	base := map[string]any{
		"generation": 42,
		"issued_at":  "2026-09-20T15:00:00Z",
		"cp_keys": []any{
			map[string]any{"id": "k1", "ed25519": base64.StdEncoding.EncodeToString(e.adminPub), "role": "admin"},
			map[string]any{"id": "mon", "ed25519": base64.StdEncoding.EncodeToString(e.monPub), "role": "read-only"},
		},
		"cp_tls_client_spki": []any{"sha256:41ab" + strings.Repeat("0", 60)},
		"data_path":          "wireguard",
		"overlay":            map[string]any{"cidr": "10.77.0.0/16", "listen_port": 51820},
		"core_endpoint":      "core.example.com:51820",
		"proxy_groups": map[string]any{
			"default": []any{
				map[string]any{"name": "core-1", "wg_public_key": strings.Repeat("A", 44), "tunnel_ip": "10.77.1.5", "api": true},
			},
		},
		"api_sources":          []any{map[string]any{"cidr": "198.51.100.0/24"}},
		"heartbeat_interval_s": 30,
		"min_agent_version":    "0.1.0",
		"webhook_url":          "https://cp.example.com/api/agents/events",
		"metrics_url":          nil,
		"backup_targets":       map[string]any{},
		"feature_flags":        map[string]any{"exec": false},
		"signed_by":            "k1",
	}
	for k, v := range overrides {
		base[k] = v
	}
	raw, err := json.Marshal(base)
	if err != nil {
		e.t.Fatal(err)
	}
	// Sign the raw bytes directly so unknown/future fields survive.
	var b apitypes.SignedBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		e.t.Fatal(err)
	}
	b.Raw = raw
	if err := Sign(&b, e.admin, e.adminID); err != nil {
		e.t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		e.t.Fatal(err)
	}
	m["signature"] = b.Signature
	out, err := json.Marshal(m)
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

// bundleRaw builds a bundle WITHOUT signing it (for signature tests).
func (e *testEnv) bundleRaw(overrides map[string]any) []byte {
	e.t.Helper()
	raw := e.bundle(overrides)
	var b apitypes.SignedBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		e.t.Fatal(err)
	}
	b.Signature = ""
	out, err := json.Marshal(b)
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

// parse parses raw bundle bytes.
func parse(t *testing.T, raw []byte) apitypes.SignedBundle {
	t.Helper()
	b, err := apitypes.ParseSignedBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var _ = netip.Addr{}

// mustKey returns the pinned key with the given id or fails the test.
func mustKey(keys *sign.KeySet, id string) sign.PinnedKey {
	pk, ok := keys.Lookup(id)
	if !ok {
		panic("key " + id + " not in keyset")
	}
	return pk
}

// base64Std base64-encodes a public key.
func base64Std(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}
