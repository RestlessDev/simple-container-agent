// SPDX-License-Identifier: Apache-2.0

package cpkit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func newTestVerifier(t *testing.T, agentID string) (AgentVerifier, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Unix(1_700_000_000, 0)
	lookup := func(id string) (ed25519.PublicKey, bool) {
		if id == agentID {
			return pub, true
		}
		return nil, false
	}
	v := NewAgentVerifier(lookup, NewNonceCache(func() time.Time { return now }, 150*time.Second, 1000), func() time.Time { return now })
	return v, priv
}

func signRequest(t *testing.T, priv ed25519.PrivateKey, agentID string, method, path string, body []byte) *http.Request {
	return signRequestNonce(t, priv, agentID, method, path, body, "nonce1234567890123456")
}

func signRequestNonce(t *testing.T, priv ed25519.PrivateKey, agentID string, method, path string, body []byte, nonce string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	sign.Sign(priv, agentID, req, body, time.Unix(1_700_000_000, 0), nonce)
	return req
}

func TestHeartbeatHandler_StoresAndRepliesGeneration(t *testing.T) {
	store := newFakeAgentStore()
	ver, priv := newTestVerifier(t, "agt_1")
	gen := func(ctx context.Context, agentID string) int64 { return 7 }
	h := HeartbeatHandler(store, gen, ver)

	hb := apitypes.Heartbeat{AgentID: "agt_1", Version: "1.0.0", UptimeS: 42}
	body, _ := json.Marshal(hb)
	req := signRequest(t, priv, "agt_1", http.MethodPost, "/api/agents/agt_1/heartbeat", body)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}
	var resp apitypes.HeartbeatResponse
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.LatestGeneration == nil || *resp.LatestGeneration != 7 {
		t.Errorf("latest_generation = %v, want 7", resp.LatestGeneration)
	}
	if len(store.hb) != 1 || store.hb[0].UptimeS != 42 {
		t.Errorf("heartbeat not stored: %+v", store.hb)
	}
}

func TestHeartbeatHandler_Unauthorized(t *testing.T) {
	store := newFakeAgentStore()
	ver, _ := newTestVerifier(t, "agt_1")
	h := HeartbeatHandler(store, func(ctx context.Context, agentID string) int64 { return 0 }, ver)

	// No signature headers.
	hb := apitypes.Heartbeat{AgentID: "agt_1"}
	body, _ := json.Marshal(hb)
	req := httptest.NewRequest(http.MethodPost, "/api/agents/agt_1/heartbeat", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	var e map[string]any
	json.Unmarshal(rec.Body.Bytes(), &e)
	inner := e["error"].(map[string]any)
	if inner["code"] != "unauthorized" {
		t.Errorf("code = %v", inner["code"])
	}
	if inner["details"].(map[string]any)["reason"] != "signature" {
		t.Errorf("reason = %v", inner["details"])
	}
}

func TestHeartbeatHandler_AgentIDMismatch(t *testing.T) {
	store := newFakeAgentStore()
	ver, priv := newTestVerifier(t, "agt_1")
	h := HeartbeatHandler(store, func(ctx context.Context, agentID string) int64 { return 0 }, ver)

	// Signed by agt_1 but path says agt_2.
	hb := apitypes.Heartbeat{AgentID: "agt_1"}
	body, _ := json.Marshal(hb)
	req := signRequest(t, priv, "agt_1", http.MethodPost, "/api/agents/agt_2/heartbeat", body)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestConfigHandler_ReturnsBundleWithETag(t *testing.T) {
	ver, priv := newTestVerifier(t, "agt_1")
	bundle := apitypes.SignedBundle{FleetConfig: apitypes.FleetConfig{Generation: 3}}
	prov := &staticConfigProvider{bundle: bundle, ok: true}
	h := ConfigHandler(prov, ver)

	req := signRequest(t, priv, "agt_1", http.MethodGet, "/api/agents/agt_1/config", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}
	if rec.Header().Get("ETag") == "" {
		t.Error("missing ETag")
	}
	var got apitypes.SignedBundle
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Generation != 3 {
		t.Errorf("generation = %d, want 3", got.Generation)
	}
}

func TestConfigHandler_NotModified(t *testing.T) {
	ver, priv := newTestVerifier(t, "agt_1")
	bundle := apitypes.SignedBundle{FleetConfig: apitypes.FleetConfig{Generation: 3}}
	prov := &staticConfigProvider{bundle: bundle, ok: true}
	h := ConfigHandler(prov, ver)

	req := signRequest(t, priv, "agt_1", http.MethodGet, "/api/agents/agt_1/config", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	etag := rec.Header().Get("ETag")

	req2 := signRequestNonce(t, priv, "agt_1", http.MethodGet, "/api/agents/agt_1/config", nil, "nonce1234567890123457")
	req2.Header.Set("If-None-Match", etag)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusNotModified {
		t.Fatalf("status = %d, want 304", rec2.Code)
	}
}

func TestConfigHandler_UnknownAgent404(t *testing.T) {
	ver, priv := newTestVerifier(t, "agt_1")
	prov := &staticConfigProvider{ok: false}
	h := ConfigHandler(prov, ver)

	req := signRequest(t, priv, "agt_1", http.MethodGet, "/api/agents/agt_1/config", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

type staticConfigProvider struct {
	bundle apitypes.SignedBundle
	ok     bool
}

func (p *staticConfigProvider) Config(_ context.Context, agentID string) (apitypes.SignedBundle, bool, error) {
	return p.bundle, p.ok, nil
}
