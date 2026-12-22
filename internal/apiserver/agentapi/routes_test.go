// SPDX-License-Identifier: Apache-2.0

package agentapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/capacity"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/internal/wireguard"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func TestRoutes_AgentEndpointsRegistered(t *testing.T) {
	env := newTestEnv(t)
	routes := env.api.Routes()
	joined := strings.Join(routes, "\n")
	for _, want := range []string{
		"GET /v1/agent/info",
		"GET /v1/agent/health",
		"GET /v1/agent/capacity",
		"GET /v1/agent/wireguard",
		"GET /v1/agent/logs",
		"POST /v1/agent/rotate-key",
		"POST /v1/agent/decommission",
		"POST /v1/agent/upgrade",
		"PUT /v1/agent/webhooks",
		"GET /v1/agent/host-restart",
		"PUT /v1/agent/host-restart",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("route %q not registered; routes:\n%s", want, joined)
		}
	}
	// The not-in-this-task endpoints are registered elsewhere.
	for _, absent := range []string{
		"PUT /v1/agent/network",
		"PUT /v1/agent/config",
		"PUT /v1/agent/backup-targets",
	} {
		if strings.Contains(joined, absent) {
			t.Errorf("route %q must not be registered here; routes:\n%s", absent, joined)
		}
	}
}

func TestInfo_Golden(t *testing.T) {
	env := newTestEnv(t)
	env.id.agentID = "agent-7f3a9c"
	env.id.pub = apitypes.PublicKeys{
		Sign:    "s3cr3t-sign",
		Enc:     "s3cr3t-enc",
		WG:      "s3cr3t-wg",
		TLSSPKI: "sha256:abc123",
	}
	env.id.labels = map[string]string{"rack": "r1"}
	env.id.tunnel = apitypes.TunnelInfo{Mode: "wireguard", IP: "10.42.0.1"}
	env.id.host = apitypes.HostFacts{Hostname: "node-1", CPUCount: 4, MemoryBytes: 1 << 30}
	env.id.gen = 3
	env.id.started = env.clk.Now().Add(-2 * time.Hour)
	env.feat.exec = true
	env.feat.features = []string{"exec"}
	env.feat.caps = map[string]bool{"exec": true, "backup": false}
	rr := env.do(env.sg, "GET", "/v1/agent/info", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	var info apitypes.AgentInfo
	assertGolden(t, "info", rr.Body.Bytes(), &info)
}

func TestHealth_Golden(t *testing.T) {
	env := newTestEnv(t)
	last := time.Date(2026, 9, 20, 15, 4, 20, 0, time.UTC)
	gen := int64(3)
	skew := int64(-12)
	env.hl.h = apitypes.Health{
		Status: "degraded",
		Checks: map[string]apitypes.HealthCheck{
			"podman":    {OK: true, Version: "5.0.0", Backend: "podman"},
			"wireguard": {OK: true, LastHandshake: &last},
			"config":    {OK: true, AppliedGeneration: &gen},
			"clock":     {OK: false, SkewMS: &skew},
		},
		DegradedReasons: []string{"clock: skew -12ms exceeds 100ms"},
	}
	rr := env.do(env.sg, "GET", "/v1/agent/health", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	var h apitypes.Health
	assertGolden(t, "health", rr.Body.Bytes(), &h)
}

func TestCapacity_Golden(t *testing.T) {
	env := newTestEnv(t)
	env.cap.snap = capacity.Snapshot{
		Total:    capacity.Resources{MemoryBytes: 1 << 30, CPUMillicores: 4000, DiskBytes: 100 << 30, Ports: 20000},
		Reserved: capacity.Resources{MemoryBytes: 512 << 20, CPUMillicores: 1000, DiskBytes: 10 << 30},
		Committed: capacity.Committed{
			RunningMemoryBytes: 256 << 20, RunningCPUMillicores: 500, RunningDeployments: 2,
			DiskRunningBytes: 20 << 30, DiskStoppedBytes: 5 << 30, Ports: 3,
		},
		Free:        capacity.Resources{MemoryBytes: 256 << 20, CPUMillicores: 2500, DiskBytes: 65 << 30, Ports: 19997},
		Deployments: capacity.Counts{Total: 3, Running: 2, Stopped: 1, Max: 50},
	}
	rr := env.do(env.sg, "GET", "/v1/agent/capacity", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	var c apitypes.Capacity
	assertGolden(t, "capacity", rr.Body.Bytes(), &c)
}

func TestWireGuard_Golden(t *testing.T) {
	env := newTestEnv(t)
	last := time.Date(2026, 9, 20, 15, 4, 20, 0, time.UTC)
	env.wg.st = wireguard.Status{
		Interface: "sca0", TunnelIP: mustAddr("10.42.0.1"), MTU: 1420, ListenPort: 51820,
		Peers: []wireguard.PeerStatus{
			{Name: "cp-1", PublicKey: "peer-pub-1", TunnelIP: mustAddr("10.42.0.2"), API: true,
				Endpoint: "203.0.113.5:51820", LastHandshake: last, RxBytes: 1024, TxBytes: 2048},
			{Name: "cp-2", PublicKey: "peer-pub-2", TunnelIP: mustAddr("10.42.0.3"), API: false,
				Endpoint: "198.51.100.7:51820", RxBytes: 0, TxBytes: 0},
		},
	}
	rr := env.do(env.sg, "GET", "/v1/agent/wireguard", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	var wg apitypes.WireGuardStatus
	assertGolden(t, "wireguard", rr.Body.Bytes(), &wg)
}

// assertGolden decodes the response body into v, re-marshals it
// indented, and compares against testdata/<name>.golden.
func assertGolden(t *testing.T, name string, body []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(body, v); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	got, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	testutil.Golden(t, name, append(got, '\n'))
}
