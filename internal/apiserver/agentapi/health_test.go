// SPDX-License-Identifier: Apache-2.0

package agentapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func TestHealth_Shape(t *testing.T) {
	env := newTestEnv(t)
	env.hl.h = apitypes.Health{
		Status: "ok",
		Checks: map[string]apitypes.HealthCheck{
			"podman": {OK: true, Version: "5.0.0", Backend: "podman"},
		},
		DegradedReasons: []string{},
	}
	rr := env.do(env.sg, "GET", "/v1/agent/health", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	var h apitypes.Health
	if err := json.Unmarshal(rr.Body.Bytes(), &h); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if h.Status != "ok" {
		t.Fatalf("status: %q", h.Status)
	}
	if len(h.Checks) != 1 || !h.Checks["podman"].OK || h.Checks["podman"].Version != "5.0.0" {
		t.Fatalf("checks: %+v", h.Checks)
	}
	if len(h.DegradedReasons) != 0 {
		t.Fatalf("degraded_reasons: %v", h.DegradedReasons)
	}
}

func TestHealth_ReadOnlyAllowed(t *testing.T) {
	env := newTestEnv(t)
	rr := env.do(env.ro, "GET", "/v1/agent/health", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
}

func TestHealth_UnsignedIs401(t *testing.T) {
	env := newTestEnv(t)
	rr := httptest.NewRecorder()
	env.api.Handler().ServeHTTP(rr, httptest.NewRequest("GET", "/v1/agent/health", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rr.Code)
	}
}

func TestHealth_ServedWhileNotReady(t *testing.T) {
	env := newTestEnv(t)
	env.ready.ok = false
	rr := env.do(env.sg, "GET", "/v1/agent/health", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
}
