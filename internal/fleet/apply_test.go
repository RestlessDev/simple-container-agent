// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func TestApply_AppliesAndPersists(t *testing.T) {
	env := newTestEnv(t)
	gen, changed, err := env.m.Apply(context.Background(), env.bundle(nil), "push")
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if gen != 42 || !changed {
		t.Fatalf("gen = %d, changed = %v", gen, changed)
	}
	if env.m.Generation(context.Background()) != 42 {
		t.Fatal("generation not persisted")
	}
	raw, ok, err := env.store.Bundle(context.Background())
	if err != nil || !ok {
		t.Fatalf("bundle not persisted: ok=%v err=%v", ok, err)
	}
	if !strings.Contains(string(raw), `"generation":42`) {
		t.Fatalf("persisted bundle wrong: %s", raw)
	}
	// WireGuard peers were reconfigured.
	if len(env.wg.cfgs) != 1 {
		t.Fatalf("wg reconfigures = %d, want 1", len(env.wg.cfgs))
	}
	if env.wg.cfgs[0].Address.String() != "10.77.0.7/32" {
		t.Fatalf("wg address = %s", env.wg.cfgs[0].Address)
	}
	if len(env.wg.cfgs[0].Peers) != 1 || env.wg.cfgs[0].Peers[0].TunnelIP.String() != "10.77.1.5" {
		t.Fatalf("wg peers = %+v", env.wg.cfgs[0].Peers)
	}
	// Firewall was applied.
	if env.fw.calls != 1 {
		t.Fatalf("firewall applies = %d, want 1", env.fw.calls)
	}
	// Keys and pins were swapped.
	if len(env.pins.Pins()) != 1 {
		t.Fatalf("pins = %v, want 1", env.pins.Pins())
	}
	// The config.applied event was emitted.
	if len(env.events.events) != 1 || env.events.events[0].Type != apitypes.EventConfigApplied {
		t.Fatalf("events = %+v", env.events.events)
	}
	if !strings.Contains(string(env.events.events[0].Data), `"generation":42`) {
		t.Fatalf("event data = %s", env.events.events[0].Data)
	}
}

func TestApply_StaleGeneration(t *testing.T) {
	env := newTestEnv(t)
	if _, _, err := env.m.Apply(context.Background(), env.bundle(nil), "push"); err != nil {
		t.Fatal(err)
	}
	raw := env.bundle(map[string]any{"generation": 41})
	_, _, err := env.m.Apply(context.Background(), raw, "push")
	var se *StaleGenerationError
	if !errors.As(err, &se) {
		t.Fatalf("error = %v, want StaleGenerationError", err)
	}
	if se.Applied != 42 {
		t.Fatalf("applied = %d, want 42", se.Applied)
	}
}

func TestApply_SameGenerationDifferentBundleRejected(t *testing.T) {
	env := newTestEnv(t)
	if _, _, err := env.m.Apply(context.Background(), env.bundle(nil), "push"); err != nil {
		t.Fatal(err)
	}
	raw := env.bundle(map[string]any{"webhook_url": "https://other.example.com/events"})
	_, _, err := env.m.Apply(context.Background(), raw, "push")
	var se *StaleGenerationError
	if !errors.As(err, &se) {
		t.Fatalf("error = %v, want StaleGenerationError", err)
	}
}

func TestApply_IdempotentNoOp(t *testing.T) {
	env := newTestEnv(t)
	raw := env.bundle(nil)
	if _, _, err := env.m.Apply(context.Background(), raw, "push"); err != nil {
		t.Fatal(err)
	}
	gen, changed, err := env.m.Apply(context.Background(), raw, "push")
	if err != nil {
		t.Fatal(err)
	}
	if gen != 42 || changed {
		t.Fatalf("gen = %d, changed = %v, want 42, false", gen, changed)
	}
	if len(env.events.events) != 1 {
		t.Fatalf("events = %d, want 1 (no event for a no-op)", len(env.events.events))
	}
}

func TestApply_InvalidSignature(t *testing.T) {
	env := newTestEnv(t)
	raw := env.bundle(nil)
	var m map[string]any
	if err := jsonUnmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["generation"] = 43
	tampered, _ := jsonMarshal(m)
	_, _, err := env.m.Apply(context.Background(), tampered, "push")
	wantReason(t, err, ReasonSignature)
}

func TestApply_UnknownSigner(t *testing.T) {
	env := newTestEnv(t)
	raw := env.bundle(nil)
	var m map[string]any
	if err := jsonUnmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["signed_by"] = "nope"
	re, _ := jsonMarshal(m)
	_, _, err := env.m.Apply(context.Background(), re, "push")
	wantReason(t, err, ReasonUnknownKey)
}

func TestApply_FirewallFailureRollsBackToPreviousGeneration(t *testing.T) {
	env := newTestEnv(t)
	// Apply generation 42 successfully.
	if _, _, err := env.m.Apply(context.Background(), env.bundle(nil), "push"); err != nil {
		t.Fatal(err)
	}
	// Generation 43 fails at the firewall.
	env.fw.err = errors.New("iptables: no chain")
	raw43 := env.bundle(map[string]any{"generation": 43})
	_, _, err := env.m.Apply(context.Background(), raw43, "push")
	wantReason(t, err, ReasonApplyFailed)
	// The previous generation is restored.
	if env.m.Generation(context.Background()) != 42 {
		t.Fatalf("generation after rollback = %d, want 42", env.m.Generation(context.Background()))
	}
	raw, _, _ := env.store.Bundle(context.Background())
	if !strings.Contains(string(raw), `"generation":42`) {
		t.Fatalf("bundle after rollback = %s", raw)
	}
	// The firewall was re-applied from the previous bundle.
	if env.fw.calls != 3 {
		t.Fatalf("firewall applies = %d, want 3 (42, 43, rollback to 42)", env.fw.calls)
	}
	// So were the WireGuard peers.
	if len(env.wg.cfgs) != 3 {
		t.Fatalf("wg reconfigures = %d, want 3", len(env.wg.cfgs))
	}
}

func TestApply_NotifiesSubscribers(t *testing.T) {
	env := newTestEnv(t)
	var hb time.Duration
	var webhook string
	var metrics *string
	env.m.OnHeartbeatInterval = func(d time.Duration) { hb = d }
	env.m.OnWebhookURL = func(u string) { webhook = u }
	env.m.OnMetricsURL = func(u *string) { metrics = u }
	raw := env.bundle(map[string]any{
		"heartbeat_interval_s": 60,
		"webhook_url":          "https://cp.example.com/hooks",
		"metrics_url":          "https://cp.example.com/metrics",
	})
	if _, _, err := env.m.Apply(context.Background(), raw, "push"); err != nil {
		t.Fatal(err)
	}
	if hb != 60*time.Second {
		t.Fatalf("heartbeat interval = %v", hb)
	}
	if webhook != "https://cp.example.com/hooks" {
		t.Fatalf("webhook url = %q", webhook)
	}
	if metrics == nil || *metrics != "https://cp.example.com/metrics" {
		t.Fatalf("metrics url = %v", metrics)
	}
}

// guide §16.1: backup targets delivered in fleet config reach the
// target store.
func TestApply_DeliversBackupTargets(t *testing.T) {
	env := newTestEnv(t)
	var got map[string]apitypes.BackupTarget
	env.m.OnBackupTargets = func(ts map[string]apitypes.BackupTarget) { got = ts }
	raw := env.bundle(map[string]any{
		"backup_targets": map[string]any{
			"b2-main": map[string]any{"endpoint": "https://s3.example.com", "bucket": "bk"},
		},
	})
	if _, _, err := env.m.Apply(context.Background(), raw, "push"); err != nil {
		t.Fatal(err)
	}
	if got["b2-main"].Bucket != "bk" || got["b2-main"].Endpoint != "https://s3.example.com" {
		t.Fatalf("backup targets = %+v", got)
	}
}

func TestApplyNetworkOnly_MergesNonNetworkFields(t *testing.T) {
	env := newTestEnv(t)
	// Apply a full bundle with a webhook URL.
	if _, _, err := env.m.Apply(context.Background(), env.bundle(nil), "push"); err != nil {
		t.Fatal(err)
	}
	// Network-only update: new generation, new group; webhook URL absent.
	raw := env.bundle(map[string]any{
		"generation": 43,
		"proxy_groups": map[string]any{
			"default": []any{
				map[string]any{"name": "core-2", "wg_public_key": strings.Repeat("B", 44), "tunnel_ip": "10.77.1.6"},
			},
		},
	})
	gen, changed, err := env.m.ApplyNetworkOnly(context.Background(), raw)
	if err != nil {
		t.Fatalf("ApplyNetworkOnly: %v", err)
	}
	if gen != 43 || !changed {
		t.Fatalf("gen = %d, changed = %v", gen, changed)
	}
	// The merged bundle keeps the previous webhook URL.
	cur, _, _ := env.store.Bundle(context.Background())
	if !strings.Contains(string(cur), `"webhook_url":"https://cp.example.com/api/agents/events"`) {
		t.Fatalf("merged bundle lost the webhook url: %s", cur)
	}
	if !strings.Contains(string(cur), `"generation":43`) {
		t.Fatalf("merged bundle wrong generation: %s", cur)
	}
}

func TestApplyNetworkOnly_StaleGeneration(t *testing.T) {
	env := newTestEnv(t)
	if _, _, err := env.m.Apply(context.Background(), env.bundle(nil), "push"); err != nil {
		t.Fatal(err)
	}
	raw := env.bundle(map[string]any{"generation": 41})
	_, _, err := env.m.ApplyNetworkOnly(context.Background(), raw)
	var se *StaleGenerationError
	if !errors.As(err, &se) {
		t.Fatalf("error = %v, want StaleGenerationError", err)
	}
}

func jsonUnmarshal(raw []byte, v any) error { return json.Unmarshal(raw, v) }

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }

// TestPushAndPullConverge: push gen 5, then a pull returning gen 6
// applies; a pull returning gen 5 (already applied) is a no-op.
func TestPushAndPullConverge(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	gen, changed, err := env.m.Apply(ctx, env.bundle(map[string]any{"generation": 5}), "push")
	if err != nil || gen != 5 || !changed {
		t.Fatalf("push gen 5: gen=%d changed=%v err=%v", gen, changed, err)
	}

	gen, changed, err = env.m.Apply(ctx, env.bundle(map[string]any{"generation": 6}), "pull")
	if err != nil || gen != 6 || !changed {
		t.Fatalf("pull gen 6: gen=%d changed=%v err=%v", gen, changed, err)
	}

	gen, changed, err = env.m.Apply(ctx, env.bundle(map[string]any{"generation": 5}), "pull")
	if err == nil || gen != 6 || changed {
		t.Fatalf("pull gen 5 after 6: gen=%d changed=%v err=%v, want stale rejection", gen, changed, err)
	}
	var se *StaleGenerationError
	if !errors.As(err, &se) || se.Applied != 6 {
		t.Fatalf("error = %v, want StaleGenerationError{Applied: 6}", err)
	}

	gen, changed, err = env.m.Apply(ctx, env.bundle(map[string]any{"generation": 6}), "pull")
	if err != nil || gen != 6 || changed {
		t.Fatalf("pull gen 6 again: gen=%d changed=%v err=%v, want idempotent no-op", gen, changed, err)
	}
}

func TestMinAgentVersion_FromAppliedBundle(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	if v := env.m.MinAgentVersion(ctx); v != "" {
		t.Fatalf("before apply = %q, want empty", v)
	}
	if _, _, err := env.m.Apply(ctx, env.bundle(map[string]any{"min_agent_version": "0.2.0"}), "push"); err != nil {
		t.Fatal(err)
	}
	if v := env.m.MinAgentVersion(ctx); v != "0.2.0" {
		t.Fatalf("min_agent_version = %q, want 0.2.0", v)
	}
}

// host_restarts reaches the restart planner, and a malformed one is
// refused with the bundle.
func TestHostRestarts_AppliedAndValidated(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()
	if p := env.m.HostRestarts(ctx); p != nil {
		t.Fatalf("before apply = %+v", p)
	}
	if _, _, err := env.m.Apply(ctx, env.bundle(map[string]any{
		"host_restarts": map[string]any{"enabled": true, "window_start": "02:30"}}), "push"); err != nil {
		t.Fatal(err)
	}
	if p := env.m.HostRestarts(ctx); p == nil || !p.Enabled || p.WindowStart != "02:30" {
		t.Fatalf("policy = %+v", p)
	}
	var bad *InvalidConfigError
	if _, _, err := env.m.Apply(ctx, env.bundle(map[string]any{
		"generation": 44, "host_restarts": map[string]any{"enabled": true, "window_start": "2am"}}), "push"); !errors.As(err, &bad) {
		t.Fatalf("a malformed policy was applied: %v", err)
	}
}
