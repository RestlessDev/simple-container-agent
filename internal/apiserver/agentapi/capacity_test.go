// SPDX-License-Identifier: Apache-2.0

package agentapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func TestCapacity_Shape(t *testing.T) {
	env := newTestEnv(t)
	env.cap.snap = capacitySnapshot()
	rr := env.do(env.sg, "GET", "/v1/agent/capacity", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	var c apitypes.Capacity
	if err := json.Unmarshal(rr.Body.Bytes(), &c); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if c.Total.MemoryBytes != 1<<30 || c.Total.CPUMillicores != 4000 {
		t.Fatalf("total: %+v", c.Total)
	}
	if c.Free.Ports != 19997 {
		t.Fatalf("free.ports: %d", c.Free.Ports)
	}
	if c.Deployments.Total != 3 || c.Deployments.Running != 2 || c.Deployments.Max != 50 {
		t.Fatalf("deployments: %+v", c.Deployments)
	}
}

func TestCapacity_ReadOnlyAllowed(t *testing.T) {
	env := newTestEnv(t)
	rr := env.do(env.ro, "GET", "/v1/agent/capacity", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
}

func TestCapacity_UnsignedIs401(t *testing.T) {
	env := newTestEnv(t)
	rr := httptest.NewRecorder()
	env.api.Handler().ServeHTTP(rr, httptest.NewRequest("GET", "/v1/agent/capacity", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rr.Code)
	}
}

func TestCapacity_ErrorPropagated(t *testing.T) {
	env := newTestEnv(t)
	env.cap.err = apierr.NewCode(apierr.Internal, "ledger unavailable")
	rr := env.do(env.sg, "GET", "/v1/agent/capacity", nil)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500: %s", rr.Code, rr.Body.String())
	}
	var eb apitypes.ErrorBody
	if err := json.Unmarshal(rr.Body.Bytes(), &eb); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if eb.Error.Code != apierr.Internal {
		t.Fatalf("code: %q", eb.Error.Code)
	}
}
