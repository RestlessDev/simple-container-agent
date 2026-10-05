// SPDX-License-Identifier: Apache-2.0

package agentapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func TestDecommission_202OperationKindAgentDecommission(t *testing.T) {
	env := newTestEnv(t)
	env.dec.op = apitypes.Operation{ID: "op-1", Kind: apitypes.OpAgentDecommission, State: apitypes.OpRunning}
	rr := env.do(env.sg, "POST", "/v1/agent/decommission", []byte(`{"confirm":"agent-1"}`))
	if rr.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202: %s", rr.Code, rr.Body.String())
	}
	if loc := rr.Header().Get("Location"); loc != "/v1/operations/op-1" {
		t.Fatalf("Location: %q", loc)
	}
	var op apitypes.Operation
	if err := json.Unmarshal(rr.Body.Bytes(), &op); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if op.Kind != apitypes.OpAgentDecommission {
		t.Fatalf("kind: %q", op.Kind)
	}
	if op.DeploymentID != "" {
		t.Fatalf("deployment_id: %q, want empty", op.DeploymentID)
	}
}

func TestDecommission_ConfirmMustMatchAgentID(t *testing.T) {
	env := newTestEnv(t)
	rr := env.do(env.sg, "POST", "/v1/agent/decommission", []byte(`{"confirm":"wrong-id"}`))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", rr.Code, rr.Body.String())
	}
	var eb apitypes.ErrorBody
	if err := json.Unmarshal(rr.Body.Bytes(), &eb); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if eb.Error.Code != "invalid_request" || eb.Error.Details["parameter"] != "confirm" {
		t.Fatalf("error: %+v", eb.Error)
	}
	// The agent id is never echoed back.
	if strings.Contains(rr.Body.String(), "agent-1") {
		t.Fatalf("response echoes the agent id: %s", rr.Body.String())
	}
}

func TestDecommission_ConcurrentSecondCallIs409OperationInProgress(t *testing.T) {
	env := newTestEnv(t)
	env.dec.err = apierr.NewCode(apierr.OperationInProgress, "operation in progress").
		WithDetails("operation_id", "op-1")
	rr := env.do(env.sg, "POST", "/v1/agent/decommission", []byte(`{"confirm":"agent-1"}`))
	if rr.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409: %s", rr.Code, rr.Body.String())
	}
	var eb apitypes.ErrorBody
	if err := json.Unmarshal(rr.Body.Bytes(), &eb); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if eb.Error.Code != "operation_in_progress" || eb.Error.Details["operation_id"] != "op-1" {
		t.Fatalf("error: %+v", eb.Error)
	}
}

func TestDecommission_AdminOnly(t *testing.T) {
	env := newTestEnv(t)
	rr := env.do(env.ro, "POST", "/v1/agent/decommission", []byte(`{"confirm":"agent-1"}`))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403: %s", rr.Code, rr.Body.String())
	}
}

func TestDecommission_UnsignedIs401(t *testing.T) {
	env := newTestEnv(t)
	rr := httptest.NewRecorder()
	env.api.Handler().ServeHTTP(rr, httptest.NewRequest("POST", "/v1/agent/decommission", strings.NewReader(`{"confirm":"agent-1"}`)))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rr.Code)
	}
}
