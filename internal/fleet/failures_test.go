// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// brokenKV is a kv table that fails on chosen keys.
type brokenKV struct {
	kv       map[string][]byte
	get, put string
}

var errKV = errors.New("database is locked")

func (b *brokenKV) KVGet(_ context.Context, key string) ([]byte, error) {
	if key == b.get {
		return nil, errKV
	}
	v, ok := b.kv[key]
	if !ok {
		return nil, state.ErrNotFound
	}
	return v, nil
}

func (b *brokenKV) KVPut(_ context.Context, key string, val []byte) error {
	if key == b.put {
		return errKV
	}
	b.kv[key] = val
	return nil
}

// A first bundle that cannot be applied leaves none applied, so the same
// generation is fetched and tried again.
func TestApply_FirstBundleFailsAndIsRetried(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	raw := env.bundle(nil)
	env.wg.err = errors.New("no such device")
	_, _, err := env.m.Apply(ctx, raw, "register")
	wantReason(t, err, ReasonApplyFailed)
	if _, ok, _ := env.store.Bundle(ctx); ok || env.m.Generation(ctx) != 0 {
		t.Errorf("after the failure: bundle %v, generation %d; want none", ok, env.m.Generation(ctx))
	}
	env.wg.err = nil
	if gen, changed, err := env.m.Apply(ctx, raw, "pull"); err != nil || gen != 42 || !changed {
		t.Errorf("second try = %d, %v, %v", gen, changed, err)
	}
}

// An apply that is interrupted between its writes is done again.
func TestCommit_Interrupted(t *testing.T) {
	kv := &brokenKV{kv: map[string][]byte{}}
	s := NewStore(kv)
	ctx := context.Background()
	if err := s.Commit(ctx, []byte("one"), 1); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{kvPrevious, kvBundle, kvGeneration} {
		kv.put = key
		if err := s.Commit(ctx, []byte("two"), 2); !errors.Is(err, errKV) {
			t.Errorf("writing %s fails: %v", key, err)
		}
		if gen, err := s.Generation(ctx); err != nil || gen != 1 {
			t.Errorf("writing %s fails: generation %d, %v; want 1", key, gen, err)
		}
	}
	kv.put = ""
	kv.kv[kvPrevious] = []byte("[")
	if err := s.RestorePrevious(ctx); err == nil {
		t.Error("a broken previous bundle: no error")
	}
	kv.kv[kvGeneration] = []byte("x")
	if _, err := s.Generation(ctx); err == nil {
		t.Error("a broken generation: no error")
	}
	kv.get = kvBundle
	if err := s.Commit(ctx, []byte("two"), 2); !errors.Is(err, errKV) {
		t.Errorf("reading the bundle fails: %v", err)
	}
	kv.get = kvPrevious
	if err := s.RestorePrevious(ctx); !errors.Is(err, errKV) {
		t.Errorf("reading the previous bundle fails: %v", err)
	}
}

// Failures of the database reach the caller; the readers of single fields
// fall back to "nothing applied".
func TestManager_DatabaseFailures(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	kv := &brokenKV{kv: map[string][]byte{}}
	env.m.Store = NewStore(kv)
	if env.m.FeatureFlags(ctx) != nil || env.m.HostRestarts(ctx) != nil || env.m.MinAgentVersion(ctx) != "" {
		t.Error("something is set without a bundle")
	}
	if _, _, err := env.m.Apply(ctx, env.bundle(map[string]any{"feature_flags": map[string]any{"exec": true}}), "push"); err != nil {
		t.Fatal(err)
	}
	if !env.m.FeatureFlags(ctx)["exec"] {
		t.Error("the exec flag is not reported")
	}
	next := env.bundle(map[string]any{"generation": 43})
	for _, c := range []struct{ get, put string }{{kvBundle, ""}, {"", kvPrevious}} {
		kv.get, kv.put = c.get, c.put
		if _, _, err := env.m.Apply(ctx, next, "push"); err == nil {
			t.Errorf("%+v: Apply: no error", c)
		}
		if _, _, err := env.m.ApplyNetworkOnly(ctx, next); err == nil {
			t.Errorf("%+v: ApplyNetworkOnly: no error", c)
		}
	}
	// The rollback itself can fail too; the bundle is refused all the same.
	env.fw.err = errors.New("nft: busy")
	for _, c := range []struct{ get, put string }{{kvPrevious, ""}, {"", ""}} {
		kv.get, kv.put = c.get, c.put
		_, _, err := env.m.Apply(ctx, next, "push")
		wantReason(t, err, ReasonApplyFailed)
		kv.kv[kvGeneration] = []byte("42")
	}
	kv.get = kvGeneration
	if got := env.m.Generation(ctx); got != 0 {
		t.Errorf("unreadable generation = %d", got)
	}
	kv.get, kv.kv[kvBundle] = "", []byte("[")
	if env.m.FeatureFlags(ctx) != nil || env.m.HostRestarts(ctx) != nil || env.m.MinAgentVersion(ctx) != "" {
		t.Error("something is set by a broken bundle")
	}
	if _, err := env.m.Groups(ctx); err == nil {
		t.Error("Groups of a broken bundle: no error")
	}
	kv.kv[kvGeneration] = []byte("1")
	_, _, err := env.m.ApplyNetworkOnly(ctx, next)
	wantReason(t, err, ReasonMalformed)
	kv.get = kvBundle
	if _, err := env.m.Groups(ctx); !errors.Is(err, errKV) {
		t.Errorf("Groups without a database: %v", err)
	}
}

func TestApplyNetworkOnly_Refusals(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	_, _, err := env.m.ApplyNetworkOnly(ctx, []byte("["))
	wantReason(t, err, ReasonMalformed)
	_, _, err = env.m.Apply(ctx, []byte("["), "push")
	wantReason(t, err, ReasonMalformed)
	_, _, err = env.m.ApplyNetworkOnly(ctx, env.bundleRaw(nil))
	wantReason(t, err, ReasonSignature)
	_, _, err = env.m.ApplyNetworkOnly(ctx, env.bundle(map[string]any{"data_path": "carrier pigeon"}))
	wantReason(t, err, ReasonMalformed)
	// Without a bundle yet it is applied as a whole; again it is a no-op.
	raw := env.bundle(nil)
	if _, changed, err := env.m.ApplyNetworkOnly(ctx, raw); err != nil || !changed {
		t.Errorf("first bundle: changed %v, %v", changed, err)
	}
	if gen, changed, err := env.m.ApplyNetworkOnly(ctx, raw); err != nil || changed || gen != 42 {
		t.Errorf("same generation = %d, %v, %v", gen, changed, err)
	}
	env.fw.err = errors.New("nft: busy")
	_, _, err = env.m.ApplyNetworkOnly(ctx, env.bundle(map[string]any{"generation": 43}))
	wantReason(t, err, ReasonApplyFailed)
}

func TestRails_Malformed(t *testing.T) {
	peer := func(ip string) map[string]any {
		return map[string]any{"g": []any{map[string]any{"name": "p", "wg_public_key": "k", "tunnel_ip": ip}}}
	}
	cidr := func(c string) map[string]any { return map[string]any{"g": []any{map[string]any{"cidr": c}}} }
	source := func(c string) []any { return []any{map[string]any{"cidr": c}} }
	for name, c := range map[string]struct {
		over map[string]any
		want string
	}{
		"too large":         {map[string]any{"padding": strings.Repeat("x", maxBundleBytes)}, ReasonMalformed},
		"entry of no kind":  {map[string]any{"proxy_groups": map[string]any{"g": []any{map[string]any{}}}}, ReasonMalformed},
		"overlay":           {map[string]any{"overlay": map[string]any{"cidr": "x"}}, ReasonMalformed},
		"tunnel address":    {map[string]any{"proxy_groups": peer("x")}, ReasonMalformed},
		"group prefix":      {map[string]any{"data_path": "direct", "proxy_groups": cidr("x")}, ReasonMalformed},
		"source prefix":     {map[string]any{"data_path": "direct", "proxy_groups": nil, "api_sources": source("x")}, ReasonMalformed},
		"broad IPv4 prefix": {map[string]any{"data_path": "direct", "proxy_groups": cidr("10.0.0.0/8")}, ReasonDirectBroadCIDR},
		"broad IPv6 prefix": {map[string]any{"data_path": "direct", "proxy_groups": cidr("2001:db8::/32")}, ReasonDirectBroadCIDR},
	} {
		env := newTestEnv(t)
		env.m.Local.AllowDirect = true
		_, _, err := env.m.Apply(context.Background(), env.bundle(c.over), "push")
		var ice *InvalidConfigError
		if !errors.As(err, &ice) || ice.Reason != c.want {
			t.Errorf("%s: %v, want %s", name, err, c.want)
		} else if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: the error does not name its reason: %v", name, err)
		}
	}
	if got := (&StaleGenerationError{Applied: 7}).Error(); !strings.Contains(got, "7") {
		t.Errorf("stale: %s", got)
	}
}

// Without a usable registration no WireGuard bundle is applied.
func TestApply_Identity(t *testing.T) {
	for name, id := range map[string]*fakeIdentity{
		"not registered": {},
		"no overlay":     {ok: true, id: state.Identity{TunnelIP: "10.77.0.7"}},
		"no tunnel":      {ok: true, id: state.Identity{TunnelIP: "x", OverlayCIDR: "10.77.0.0/16"}},
	} {
		env := newTestEnv(t)
		env.m.Identity = id
		if _, _, err := env.m.Apply(context.Background(), env.bundle(nil), "push"); err == nil {
			t.Errorf("%s: no error", name)
		}
		if len(env.wg.cfgs) != 0 {
			t.Errorf("%s: WireGuard was configured", name)
		}
	}
	env := newTestEnv(t)
	if _, err := env.m.wgConfig(context.Background(), apitypes.SignedBundle{}); err != nil {
		t.Fatal(err)
	}
	if ip, err := env.m.assignedTunnelIP(context.Background()); err != nil || ip.String() != "10.77.0.7" {
		t.Errorf("tunnel IP = %v, %v", ip, err)
	}
	env.m.Identity = &fakeIdentity{}
	if _, err := env.m.assignedTunnelIP(context.Background()); !errors.Is(err, errNotRegistered) {
		t.Errorf("tunnel IP without registration: %v", err)
	}
	if _, err := env.m.wgConfig(context.Background(), apitypes.SignedBundle{}); !errors.Is(err, errNotRegistered) {
		t.Errorf("WireGuard config without registration: %v", err)
	}
}

// Keys that cannot be used are left out of the key set, the rest is used.
func TestSwapKeys_SkipsBadKeys(t *testing.T) {
	env := newTestEnv(t)
	env.m.swapKeys(apitypes.SignedBundle{FleetConfig: apitypes.FleetConfig{CPKeys: []apitypes.CPKey{
		{ID: "good", Ed25519: base64Std(env.adminPub), Role: "admin"},
		{ID: "not-base64", Ed25519: "%", Role: "admin"},
		{ID: "no-role", Ed25519: base64Std(env.adminPub), Role: "king"},
	}}})
	for id, want := range map[string]bool{"good": true, "not-base64": false, "no-role": false} {
		if _, ok := env.keys.Lookup(id); ok != want {
			t.Errorf("key %s pinned: %v, want %v", id, ok, want)
		}
	}
}

func TestGroups_DuplicatesOnce(t *testing.T) {
	env := newTestEnv(t)
	env.m.Local.AllowDirect = true
	source := map[string]any{"cidr": "198.51.100.0/24"}
	raw := env.bundle(map[string]any{
		"data_path":    "direct",
		"proxy_groups": map[string]any{"g": []any{source, source}},
		"api_sources":  []any{source, source},
	})
	if _, _, err := env.m.Apply(context.Background(), raw, "push"); err != nil {
		t.Fatal(err)
	}
	got, err := env.m.Groups(context.Background())
	if err != nil || len(got.Groups) != 1 || len(got.Groups[0].Members) != 1 || len(got.APIAllowed) != 1 {
		t.Errorf("groups = %+v, %v", got, err)
	}
}

func TestPinSet_TLSConfig(t *testing.T) {
	cert, spki := testutil.GenCert(t)
	raw := cert.Certificate
	if cfg := NewPinSet(nil).TLSConfig(); cfg.InsecureSkipVerify || cfg.MinVersion != tls.VersionTLS13 {
		t.Error("without pins the certificate chain must be checked")
	}
	check := NewPinSet([]string{"sha256:00", strings.ToUpper(spki)}).TLSConfig().VerifyPeerCertificate
	if err := check(raw, nil); err != nil {
		t.Errorf("the pinned certificate: %v", err)
	}
	other, _ := testutil.GenCert(t)
	for name, chain := range map[string][][]byte{"none": nil, "garbage": {[]byte("x")}, "another": other.Certificate} {
		if check(chain, nil) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestVerify_NoSigner(t *testing.T) {
	env := newTestEnv(t)
	b := parse(t, env.bundle(nil))
	b.SignedBy = ""
	if Verify(b, env.keys) == nil {
		t.Error("no signer: no error")
	}
	if err := Verify(apitypes.SignedBundle{SignedBy: "nobody", Signature: "x"}, env.keys); err == nil || !strings.Contains(err.Error(), "nobody") {
		t.Errorf("unknown signer: %v", err)
	}
}
