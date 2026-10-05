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

func TestRotateKey_200Shape(t *testing.T) {
	env := newTestEnv(t)
	eff := time.Date(2026, 9, 21, 0, 0, 30, 0, time.UTC)
	env.rot.resp = apitypes.RotateKeyResponse{
		TLSSPKI: "sha256:new-spki",
		PublicKeys: apitypes.PublicKeys{
			Sign: "new-sign",
			Enc:  "new-enc",
		},
		EffectiveAt: eff,
	}
	rr := env.do(env.sg, "POST", "/v1/agent/rotate-key", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	var resp apitypes.RotateKeyResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.TLSSPKI != "sha256:new-spki" {
		t.Fatalf("tls_spki: %q", resp.TLSSPKI)
	}
	if resp.PublicKeys.Sign != "new-sign" || resp.PublicKeys.Enc != "new-enc" {
		t.Fatalf("public_keys: %+v", resp.PublicKeys)
	}
	if !resp.EffectiveAt.Equal(eff) {
		t.Fatalf("effective_at: %v", resp.EffectiveAt)
	}
}

func TestRotateKey_NewCertAppliedOnlyAfterResponseWritten(t *testing.T) {
	env := newTestEnv(t)
	rr := env.do(env.sg, "POST", "/v1/agent/rotate-key", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	// The fake rotator records the order: Rotate is called, then the
	// swap callback. The handler must flush the response before the
	// swap, so the client always receives the new pin before the new
	// certificate goes live.
	if len(env.rot.order) != 2 {
		t.Fatalf("order: %v, want [rotate swap]", env.rot.order)
	}
	if env.rot.order[0] != "rotate" || env.rot.order[1] != "swap" {
		t.Fatalf("order: %v, want [rotate swap]", env.rot.order)
	}
}

func TestRotateKey_AdminOnly(t *testing.T) {
	env := newTestEnv(t)
	rr := env.do(env.ro, "POST", "/v1/agent/rotate-key", nil)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403: %s", rr.Code, rr.Body.String())
	}
}

func TestRotateKey_UnsignedIs401(t *testing.T) {
	env := newTestEnv(t)
	rr := httptest.NewRecorder()
	env.api.Handler().ServeHTTP(rr, httptest.NewRequest("POST", "/v1/agent/rotate-key", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rr.Code)
	}
}
