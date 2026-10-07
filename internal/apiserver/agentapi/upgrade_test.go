// SPDX-License-Identifier: Apache-2.0

package agentapi

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func TestUpgrade_202OperationKindAgentUpgrade(t *testing.T) {
	env := newTestEnv(t)
	env.up.op = apitypes.Operation{ID: "op-1", Kind: apitypes.OpAgentUpgrade, State: apitypes.OpRunning}
	rr := env.do(env.sg, "POST", "/v1/agent/upgrade",
		[]byte(`{"version":"0.3.0","url":"https://github.com/x/y.tar.gz","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","signature":"c2ln"}`))
	if rr.Code != http.StatusAccepted {
		t.Fatalf("code=%d, want 202", rr.Code)
	}
	if got := rr.Header().Get("Location"); got != "/v1/operations/op-1" {
		t.Fatalf("location=%q", got)
	}
	var op apitypes.Operation
	if err := json.Unmarshal(rr.Body.Bytes(), &op); err != nil {
		t.Fatal(err)
	}
	if op.Kind != apitypes.OpAgentUpgrade {
		t.Fatalf("kind=%q", op.Kind)
	}
}

func TestUpgrade_InvalidBodyIs400(t *testing.T) {
	env := newTestEnv(t)
	// Malformed JSON is rejected by the handler's strict decoder.
	rr := env.do(env.sg, "POST", "/v1/agent/upgrade", []byte(`{not-json`))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("malformed body code=%d, want 400", rr.Code)
	}
}

func TestUpgrade_ValidationErrorBecomes400(t *testing.T) {
	env := newTestEnv(t)
	env.up.err = apierr.NewCode(apierr.InvalidRequest, "upgrade: version: refusing downgrade").WithDetails("parameter", "version")
	rr := env.do(env.sg, "POST", "/v1/agent/upgrade",
		[]byte(`{"version":"0.1.0","url":"https://github.com/x/y.tar.gz","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","signature":"c2ln"}`))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("code=%d, want 400", rr.Code)
	}
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &body)
	if body.Error.Code != "invalid_request" {
		t.Fatalf("error code=%q, want invalid_request", body.Error.Code)
	}
}

func TestUpgrade_AdminOnly(t *testing.T) {
	env := newTestEnv(t)
	rr := env.do(env.ro, "POST", "/v1/agent/upgrade",
		[]byte(`{"version":"0.3.0","url":"https://github.com/x/y.tar.gz","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","signature":"c2ln"}`))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("code=%d, want 403 for read-only caller", rr.Code)
	}
}
