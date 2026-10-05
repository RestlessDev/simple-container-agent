// SPDX-License-Identifier: Apache-2.0

package agentapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func TestInfo_Shape(t *testing.T) {
	env := newTestEnv(t)
	env.id.agentID = "agent-1"
	env.id.pub = apitypes.PublicKeys{Sign: "s", Enc: "e"}
	env.id.labels = map[string]string{"rack": "r1"}
	env.id.tunnel = apitypes.TunnelInfo{Mode: "direct", IP: ""}
	env.id.host = apitypes.HostFacts{Hostname: "node-1"}
	env.id.gen = 2
	env.id.started = env.clk.Now().Add(-90 * time.Second)
	env.feat.features = []string{"exec"}
	env.feat.caps = map[string]bool{"exec": true}
	rr := env.do(env.sg, "GET", "/v1/agent/info", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	var info apitypes.AgentInfo
	if err := json.Unmarshal(rr.Body.Bytes(), &info); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if info.AgentID != "agent-1" || info.Version != "0.1.0" {
		t.Fatalf("agent_id/version: %q %q", info.AgentID, info.Version)
	}
	if len(info.APIVersions) != 1 || info.APIVersions[0] != "v1" {
		t.Fatalf("api_versions: %v", info.APIVersions)
	}
	if info.UptimeS != 90 {
		t.Fatalf("uptime_s: got %d, want 90", info.UptimeS)
	}
	if info.Labels["rack"] != "r1" {
		t.Fatalf("labels: %v", info.Labels)
	}
	if info.PublicKeys.Sign != "s" || info.PublicKeys.Enc != "e" {
		t.Fatalf("public_keys: %+v", info.PublicKeys)
	}
	if info.Tunnel.Mode != "direct" {
		t.Fatalf("tunnel: %+v", info.Tunnel)
	}
	if info.Host.Hostname != "node-1" {
		t.Fatalf("host: %+v", info.Host)
	}
	if info.AppliedGeneration != 2 {
		t.Fatalf("applied_generation: %d", info.AppliedGeneration)
	}
	if !info.Capabilities["exec"] {
		t.Fatalf("capabilities: %v", info.Capabilities)
	}
}

func TestInfo_CapabilitiesExecReflectsFlag(t *testing.T) {
	env := newTestEnv(t)
	env.feat.exec = true
	rr := env.do(env.sg, "GET", "/v1/agent/info", nil)
	var info apitypes.AgentInfo
	if err := json.Unmarshal(rr.Body.Bytes(), &info); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !info.Capabilities["exec"] {
		t.Fatalf("capabilities.exec: got false, want true")
	}
	env.feat.exec = false
	rr = env.do(env.sg, "GET", "/v1/agent/info", nil)
	if err := json.Unmarshal(rr.Body.Bytes(), &info); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if info.Capabilities["exec"] {
		t.Fatalf("capabilities.exec: got true, want false")
	}
}

func TestInfo_ReadOnlyAllowed(t *testing.T) {
	env := newTestEnv(t)
	rr := env.do(env.ro, "GET", "/v1/agent/info", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
}

func TestInfo_UnsignedIs401(t *testing.T) {
	env := newTestEnv(t)
	rr := httptest.NewRecorder()
	env.api.Handler().ServeHTTP(rr, httptest.NewRequest("GET", "/v1/agent/info", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rr.Code)
	}
}

func TestInfo_ServedWhileNotReady(t *testing.T) {
	env := newTestEnv(t)
	env.ready.ok = false
	rr := env.do(env.sg, "GET", "/v1/agent/info", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
}
