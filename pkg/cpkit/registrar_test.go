// SPDX-License-Identifier: Apache-2.0

package cpkit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// fakeAgentStore is an in-memory AgentStore for tests.
type fakeAgentStore struct {
	byID   map[string]AgentRecord
	byMach map[string]string // machineID -> agentID
	hb     []apitypes.Heartbeat
}

func newFakeAgentStore() *fakeAgentStore {
	return &fakeAgentStore{byID: map[string]AgentRecord{}, byMach: map[string]string{}}
}

func (s *fakeAgentStore) Get(_ context.Context, agentID string) (AgentRecord, bool, error) {
	r, ok := s.byID[agentID]
	return r, ok, nil
}
func (s *fakeAgentStore) GetByMachineID(_ context.Context, machineID string) (AgentRecord, bool, error) {
	id, ok := s.byMach[machineID]
	if !ok {
		return AgentRecord{}, false, nil
	}
	return s.byID[id], true, nil
}
func (s *fakeAgentStore) Put(_ context.Context, rec AgentRecord) error {
	s.byID[rec.AgentID] = rec
	s.byMach[rec.MachineID] = rec.AgentID
	return nil
}
func (s *fakeAgentStore) RecordHeartbeat(_ context.Context, agentID string, hb apitypes.Heartbeat) error {
	s.hb = append(s.hb, hb)
	return nil
}

func newTestRegistrar(t *testing.T) (*Registrar, *fakeAgentStore, *memAllocStore) {
	t.Helper()
	store := newFakeAgentStore()
	alloc := newMemAllocStore()
	now := time.Unix(1_700_000_000, 0)
	r := &Registrar{
		Codes: NewMemorySetupCodes(func() time.Time { return now }, testutil.SeededRand(1)),
		ID: CPIdentity{
			Keys:          []apitypes.CPKey{{ID: "cp1", Ed25519: base64.RawURLEncoding.EncodeToString(make([]byte, 32))}},
			TLSClientSPKI: []string{"sha256:41ab"},
		},
		Alloc: NewOverlayAllocator(netip.MustParsePrefix("10.77.0.0/16"), nil, alloc),
		Peers: &FilePeerWriter{Dir: t.TempDir()},
		Store: store,
		Config: RegistrationConfig{
			CPKeys:             []apitypes.CPKey{{ID: "cp1", Ed25519: base64.RawURLEncoding.EncodeToString(make([]byte, 32))}},
			TLSClientSPKI:      []string{"sha256:41ab"},
			OverlayCIDR:        "10.77.0.0/16",
			TunnelMode:         "wireguard",
			HeartbeatIntervalS: 30,
			InitialConfig: func(agentID string) apitypes.SignedBundle {
				return apitypes.SignedBundle{FleetConfig: apitypes.FleetConfig{Generation: 1}}
			},
		},
		Now:  func() time.Time { return now },
		Rand: testutil.SeededRand(1),
	}
	return r, store, alloc
}

func mustPrefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func issueCode(t *testing.T, r *Registrar) string {
	t.Helper()
	code, _, err := r.Codes.Issue(context.Background(), IssueOptions{BaseURL: "https://cp.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	dec, err := apitypes.DecodeSetupCode(code)
	if err != nil {
		t.Fatal(err)
	}
	return dec.Token
}

func validRegisterRequest(token string) apitypes.RegisterRequest {
	_, signPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, encPriv, _ := ed25519.GenerateKey(rand.Reader)
	return apitypes.RegisterRequest{
		Token: token,
		Agent: apitypes.RegisterAgent{Version: "1.0.0", MachineID: "vm-123"},
		PublicKeys: apitypes.PublicKeys{
			Sign: base64.RawURLEncoding.EncodeToString(signPriv.Public().(ed25519.PublicKey)),
			Enc:  base64.RawURLEncoding.EncodeToString(encPriv.Public().(ed25519.PublicKey)),
			WG:   "wgpubkey",
		},
		Labels: map[string]string{"env": "prod"},
	}
}

func doRegister(t *testing.T, r *Registrar, req apitypes.RegisterRequest) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(req)
	httpReq := httptest.NewRequest(http.MethodPost, RegisterPath, bytes.NewReader(body))
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httpReq)
	return rec
}

func TestRegistrar_ValidRegistration(t *testing.T) {
	r, store, _ := newTestRegistrar(t)
	code := issueCode(t, r)
	rec := doRegister(t, r, validRegisterRequest(code))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body)
	}
	var resp apitypes.RegisterResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(resp.AgentID, "agt_") {
		t.Errorf("agent_id = %q, want agt_ prefix", resp.AgentID)
	}
	if resp.Tunnel.IP != "10.77.0.1" {
		t.Errorf("tunnel ip = %q, want 10.77.0.1", resp.Tunnel.IP)
	}
	if resp.Tunnel.OverlayCIDR != "10.77.0.0/16" || resp.Tunnel.Mode != "wireguard" {
		t.Errorf("tunnel = %+v", resp.Tunnel)
	}
	if resp.HeartbeatIntervalS != 30 {
		t.Errorf("heartbeat interval = %d", resp.HeartbeatIntervalS)
	}
	if len(resp.CP.Keys) != 1 || resp.CP.Keys[0].ID != "cp1" {
		t.Errorf("cp keys = %+v", resp.CP.Keys)
	}
	if resp.FleetConfig.Generation != 1 {
		t.Errorf("fleet generation = %d", resp.FleetConfig.Generation)
	}
	// The agent record was persisted.
	if _, ok, _ := store.Get(context.Background(), resp.AgentID); !ok {
		t.Error("agent record not persisted")
	}
}

func TestRegistrar_InvalidToken(t *testing.T) {
	r, _, _ := newTestRegistrar(t)
	rec := doRegister(t, r, validRegisterRequest("bogus-token"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	var body map[string]any
	json.Unmarshal(rec.Body.Bytes(), &body)
	if body["error"].(map[string]any)["code"] != "unauthorized" {
		t.Errorf("error code = %v", body["error"])
	}
}

func TestRegistrar_UsedTokenIs401(t *testing.T) {
	r, _, _ := newTestRegistrar(t)
	code := issueCode(t, r)
	if _, err := r.Codes.Consume(context.Background(), code); err != nil {
		t.Fatal(err)
	}
	rec := doRegister(t, r, validRegisterRequest(code))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestRegistrar_IdenticalRetryWithinWindowReturnsSameRegistration(t *testing.T) {
	r, _, _ := newTestRegistrar(t)
	code := issueCode(t, r)
	req := validRegisterRequest(code)
	rec1 := doRegister(t, r, req)
	var resp1 apitypes.RegisterResponse
	json.Unmarshal(rec1.Body.Bytes(), &resp1)

	// Second identical request (same token, same machine_id) within 5 min.
	rec2 := doRegister(t, r, req)
	if rec2.Code != http.StatusOK {
		t.Fatalf("retry status = %d, body = %s", rec2.Code, rec2.Body)
	}
	var resp2 apitypes.RegisterResponse
	json.Unmarshal(rec2.Body.Bytes(), &resp2)
	if resp2.AgentID != resp1.AgentID {
		t.Errorf("retry agent_id = %q, want %q", resp2.AgentID, resp1.AgentID)
	}
	if resp2.Tunnel.IP != resp1.Tunnel.IP {
		t.Errorf("retry ip = %q, want %q", resp2.Tunnel.IP, resp1.Tunnel.IP)
	}
}

func TestRegistrar_RetryAfterWindowIs401(t *testing.T) {
	r, _, _ := newTestRegistrar(t)
	code := issueCode(t, r)
	req := validRegisterRequest(code)
	doRegister(t, r, req)

	// Advance the clock past the 5-minute window.
	now := r.Now().Add(6 * time.Minute)
	r.Now = func() time.Time { return now }
	rec := doRegister(t, r, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestRegistrar_AlreadyRegisteredVMIs409(t *testing.T) {
	r, _, _ := newTestRegistrar(t)
	code := issueCode(t, r)
	req := validRegisterRequest(code)
	doRegister(t, r, req)

	// A different token but the same machine_id -> 409.
	code2 := issueCode(t, r)
	req2 := validRegisterRequest(code2)
	req2.Agent.MachineID = req.Agent.MachineID
	rec := doRegister(t, r, req2)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409, body = %s", rec.Code, rec.Body)
	}
}

func TestRegistrar_MinVersionEnforced(t *testing.T) {
	r, _, _ := newTestRegistrar(t)
	code, _, _ := r.Codes.Issue(context.Background(), IssueOptions{
		BaseURL:    "https://cp.example.com",
		MinVersion: "1.2.0",
	})
	dec, _ := apitypes.DecodeSetupCode(code)
	req := validRegisterRequest(dec.Token)
	req.Agent.Version = "1.1.0"
	rec := doRegister(t, r, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422", rec.Code)
	}
}

func TestRegistrar_InvalidKeys(t *testing.T) {
	r, _, _ := newTestRegistrar(t)
	code := issueCode(t, r)
	req := validRegisterRequest(code)
	req.PublicKeys.Sign = "not-base64!!"
	rec := doRegister(t, r, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestRegistrar_AllocatesDistinctIPs(t *testing.T) {
	r, _, _ := newTestRegistrar(t)
	seen := map[string]bool{}
	for i := 0; i < 3; i++ {
		code := issueCode(t, r)
		req := validRegisterRequest(code)
		req.Agent.MachineID = "vm-" + string(rune('a'+i))
		rec := doRegister(t, r, req)
		var resp apitypes.RegisterResponse
		json.Unmarshal(rec.Body.Bytes(), &resp)
		if seen[resp.Tunnel.IP] {
			t.Errorf("duplicate ip %q", resp.Tunnel.IP)
		}
		seen[resp.Tunnel.IP] = true
	}
}

func TestRegistrar_RateLimitedPerIP(t *testing.T) {
	r, _, _ := newTestRegistrar(t)
	r.RateLimit = 2
	// First two attempts from the same IP are allowed (even with bad tokens).
	for i := 0; i < 2; i++ {
		rec := doRegister(t, r, validRegisterRequest("bogus"))
		if rec.Code == http.StatusTooManyRequests {
			t.Fatalf("attempt %d unexpectedly rate-limited", i+1)
		}
	}
	// Third attempt is 429 with Retry-After.
	rec := doRegister(t, r, validRegisterRequest("bogus"))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
	var body map[string]any
	json.Unmarshal(rec.Body.Bytes(), &body)
	inner := body["error"].(map[string]any)
	if inner["code"] != "rate_limited" {
		t.Errorf("code = %v", inner["code"])
	}
	if inner["details"].(map[string]any)["retry_after"] != float64(60) {
		t.Errorf("retry_after = %v", inner["details"])
	}
}
