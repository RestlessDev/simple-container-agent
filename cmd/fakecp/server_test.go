// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/cpkit"
)

// newTestServer builds a fakecp server wired to an in-memory store and a
// memory setup-code store, with a real HTTP test server.
func newTestServer(t *testing.T) (*server, *httptest.Server) {
	t.Helper()
	keys, err := loadOrCreateCPKeys(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store := newMemStore()
	codes := cpkit.NewMemorySetupCodes(time.Now, rand.Reader)
	s := newServer(store, keys, codes, "10.77.0.0/16")
	s.webhookURL = "http://127.0.0.1:1/api/agents/webhook" // unused in tests
	mux := http.NewServeMux()
	mux.Handle(cpkit.RegisterPath, s.reg.Handler())
	mux.Handle("/api/agents/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Route /api/agents/{id}/heartbeat and /api/agents/{id}/config.
		switch {
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			cpkit.HeartbeatHandler(store, s.latestGeneration, s.ver).ServeHTTP(w, r)
		case strings.HasSuffix(r.URL.Path, "/config"):
			cpkit.ConfigHandler(store, s.ver).ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	mux.Handle("/api/agents/webhook", s.webhookHandler())
	mux.Handle("/admin/", s.adminHandler())
	hsrv := httptest.NewServer(mux)
	t.Cleanup(hsrv.Close)
	return s, hsrv
}

// registerAgent registers an agent with the fake CP and returns its id
// and signing key.
func registerAgent(t *testing.T, s *server, hsrv *httptest.Server) (string, ed25519.PrivateKey) {
	t.Helper()
	code, _, err := s.codes.Issue(context.Background(), cpkit.IssueOptions{TTL: time.Hour, BaseURL: "https://cp.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := apitypes.DecodeSetupCode(code)
	if err != nil {
		t.Fatal(err)
	}
	_, signPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	req := apitypes.RegisterRequest{
		Token: decoded.Token,
		Agent: apitypes.RegisterAgent{
			Version:   "1.0.0",
			MachineID: "mach-1",
		},
		PublicKeys: apitypes.PublicKeys{
			Sign: base64.RawURLEncoding.EncodeToString(signPriv.Public().(ed25519.PublicKey)),
			Enc:  base64.RawURLEncoding.EncodeToString(signPriv.Public().(ed25519.PublicKey)),
			WG:   base64.RawURLEncoding.EncodeToString(signPriv.Public().(ed25519.PublicKey)),
		},
	}
	body, _ := json.Marshal(req)
	resp, err := http.Post(hsrv.URL+cpkit.RegisterPath, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register status = %d", resp.StatusCode)
	}
	var out apitypes.RegisterResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out.AgentID, signPriv
}

func TestRegisterAndAdminList(t *testing.T) {
	s, hsrv := newTestServer(t)
	agentID, _ := registerAgent(t, s, hsrv)

	// Admin list shows the agent.
	resp, err := http.Get(hsrv.URL + "/admin/agents")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var list struct {
		Items []adminAgentView `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 1 || list.Items[0].AgentID != agentID {
		t.Fatalf("items = %+v, want 1 agent %s", list.Items, agentID)
	}

	// Admin get.
	resp, err = http.Get(hsrv.URL + "/admin/agents/" + agentID)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get status = %d", resp.StatusCode)
	}

	// Admin delete.
	req, _ := http.NewRequest(http.MethodDelete, hsrv.URL+"/admin/agents/"+agentID, nil)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete status = %d", resp.StatusCode)
	}
	// Now the list is empty.
	resp, err = http.Get(hsrv.URL + "/admin/agents")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_ = json.NewDecoder(resp.Body).Decode(&list)
	if len(list.Items) != 0 {
		t.Fatalf("items = %+v, want empty after delete", list.Items)
	}
}

func TestRegisterBadCode(t *testing.T) {
	_, hsrv := newTestServer(t)
	_, signPriv, _ := ed25519.GenerateKey(rand.Reader)
	req := apitypes.RegisterRequest{
		Token: "deadbeef",
		Agent: apitypes.RegisterAgent{MachineID: "mach-1"},
		PublicKeys: apitypes.PublicKeys{
			Sign: base64.RawURLEncoding.EncodeToString(signPriv.Public().(ed25519.PublicKey)),
		},
	}
	body, _ := json.Marshal(req)
	resp, err := http.Post(hsrv.URL+cpkit.RegisterPath, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
}

func TestCodeCommand(t *testing.T) {
	dir := t.TempDir()
	var out, errb bytes.Buffer
	code := codeCmd([]string{"--data-dir", dir, "--ttl", "1h"}, &out, &errb)
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, errb.String())
	}
	if !bytes.Contains(out.Bytes(), []byte("code: ")) {
		t.Fatalf("stdout = %q, want code:", out.String())
	}
}

func TestAgentsCommand(t *testing.T) {
	s, hsrv := newTestServer(t)
	registerAgent(t, s, hsrv)
	var out, errb bytes.Buffer
	code := agentsCmd([]string{"--url", hsrv.URL}, &out, &errb)
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, errb.String())
	}
	if !bytes.Contains(out.Bytes(), []byte("agt_")) {
		t.Fatalf("stdout = %q, want agent id", out.String())
	}
}

func TestAdminConfig(t *testing.T) {
	s, hsrv := newTestServer(t)
	agentID, _ := registerAgent(t, s, hsrv)

	// PUT a config bundle.
	bundle := apitypes.SignedBundle{FleetConfig: apitypes.FleetConfig{Generation: 2}}
	body, _ := json.Marshal(bundle)
	req, _ := http.NewRequest(http.MethodPut, hsrv.URL+"/admin/agents/"+agentID+"/config", bytes.NewReader(body))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("put config status = %d", resp.StatusCode)
	}

	// GET it back.
	resp, err = http.Get(hsrv.URL + "/admin/agents/" + agentID + "/config")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var got apitypes.SignedBundle
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Generation != 2 {
		t.Fatalf("generation = %d, want 2", got.Generation)
	}
}

// TestAdminCodes issues setup codes via POST /admin/codes and checks the
// returned code is a sca1. code carrying the configured public URL (the way
// vm-test.sh and the e2e suite enroll an agent).
func TestAdminCodes(t *testing.T) {
	s, hsrv := newTestServer(t)
	s.publicURL = "https://10.0.2.2:19443"

	resp, err := http.Post(hsrv.URL+"/admin/codes", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var out struct {
		Code    string `json:"code"`
		Expires string `json:"expires"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.Code, "sca1.") {
		t.Fatalf("code = %q, want sca1. prefix", out.Code)
	}
	if !strings.Contains(out.Code, "aHR0cHM6Ly8xMC4wLjIuMjo") { // base64url of "https://10.0.2.2:"
		t.Fatalf("code does not embed the public URL: %q", out.Code)
	}
	if out.Expires == "" {
		t.Fatal("missing expires")
	}

	// The issued code must be usable (not already refused) — it should be
	// listed as unconsumed in the store, i.e. a second POST returns a
	// different code.
	resp2, err := http.Post(hsrv.URL+"/admin/codes", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	var out2 struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(resp2.Body).Decode(&out2); err != nil {
		t.Fatal(err)
	}
	if out2.Code == out.Code {
		t.Fatal("backend reissued the same setup code")
	}

	// GET must be rejected (POST only).
	g, err := http.Get(hsrv.URL + "/admin/codes")
	if err != nil {
		t.Fatal(err)
	}
	g.Body.Close()
	if g.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", g.StatusCode)
	}
}

func TestAdminWebhookDelivery(t *testing.T) {
	s, hsrv := newTestServer(t)
	agentID, _ := registerAgent(t, s, hsrv)

	// Set the agent's webhook URL to a local receiver.
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer recv.Close()
	s.store.mu.Lock()
	rec, _ := s.store.agents[agentID]
	if rec.Labels == nil {
		rec.Labels = make(map[string]string)
	}
	rec.Labels["webhook_url"] = recv.URL
	s.store.agents[agentID] = rec
	s.store.mu.Unlock()

	// Deliver a webhook via the admin API.
	body, _ := json.Marshal(map[string]any{"events": []any{map[string]any{"seq": 1, "type": "deployment.created"}}})
	resp, err := http.Post(hsrv.URL+"/admin/agents/"+agentID+"/webhook", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("webhook status = %d", resp.StatusCode)
	}
}

func TestHeartbeatAndConfig(t *testing.T) {
	s, hsrv := newTestServer(t)
	agentID, signPriv := registerAgent(t, s, hsrv)

	// Heartbeat (signed).
	hb := apitypes.Heartbeat{AgentID: agentID, Time: time.Now(), Version: "1.0.0"}
	hbBody, _ := json.Marshal(hb)
	req, _ := http.NewRequest(http.MethodPost, hsrv.URL+"/api/agents/"+agentID+"/heartbeat", bytes.NewReader(hbBody))
	signRequest(req, hbBody, agentID, signPriv)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat status = %d", resp.StatusCode)
	}

	// Config (signed GET).
	req, _ = http.NewRequest(http.MethodGet, hsrv.URL+"/api/agents/"+agentID+"/config", nil)
	signRequest(req, nil, agentID, signPriv)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("config status = %d", resp.StatusCode)
	}
	var bundle apitypes.SignedBundle
	if err := json.NewDecoder(resp.Body).Decode(&bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.Generation != 1 {
		t.Fatalf("generation = %d, want 1", bundle.Generation)
	}
}

// signRequest signs r with the agent's key (guide §7.2).
func signRequest(r *http.Request, body []byte, agentID string, priv ed25519.PrivateKey) {
	now := time.Now()
	nonce := randomNonce()
	canon := sign.CanonicalRequest(r.Method, r.URL.EscapedPath(), r.URL.RawQuery, now.Unix(), nonce, body)
	sig := ed25519.Sign(priv, canon)
	r.Header.Set("X-SCA-Key-Id", agentID)
	r.Header.Set("X-SCA-Timestamp", strconv.FormatInt(now.Unix(), 10))
	r.Header.Set("X-SCA-Nonce", nonce)
	r.Header.Set("X-SCA-Signature", base64.RawURLEncoding.EncodeToString(sig))
}

func TestWebhookURL(t *testing.T) {
	if got := webhookURL("https://10.0.2.2:9443/", "0.0.0.0:9443"); got != "https://10.0.2.2:9443/api/agents/webhook" {
		t.Errorf("with a public URL: %s", got)
	}
	if got := webhookURL("", "0.0.0.0:9443"); got != "https://127.0.0.1:9443/api/agents/webhook" {
		t.Errorf("without a public URL: %s", got)
	}
}
