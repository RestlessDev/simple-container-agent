// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func readAll(t *testing.T, r *http.Request) []byte {
	t.Helper()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestAgentInfo_RealServer exercises GET /agent/info against the real
// apiserver with the fake identity.
func TestAgentInfo_RealServer(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()
	info, err := ts.client.AgentInfo(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.AgentID != "agent-1" {
		t.Fatalf("agent id = %q, want agent-1", info.AgentID)
	}
	if info.PublicKeys.Sign != "c2lnbg" {
		t.Fatalf("sign key = %q", info.PublicKeys.Sign)
	}
}

// TestAgentHealth_RealServer exercises GET /agent/health.
func TestAgentHealth_RealServer(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()
	h, err := ts.client.AgentHealth(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if h.Status != "ok" {
		t.Fatalf("status = %q, want ok", h.Status)
	}
}

// TestDecommission_RealServer exercises POST /agent/decommission.
func TestDecommission_RealServer(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()
	op, err := ts.client.Decommission(context.Background(), "agent-1")
	if err != nil {
		t.Fatal(err)
	}
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("state = %q", op.State)
	}
}

// TestRotateKey_RealServer exercises POST /agent/rotate-key.
func TestRotateKey_RealServer(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()
	resp, err := ts.client.RotateKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if resp.TLSSPKI != "" {
		t.Fatalf("unexpected tls_spki %q", resp.TLSSPKI)
	}
}

// TestPutConfig_NotRegistered verifies the client sends the right
// request for PUT /agent/config (route registered by task 37, not in
// this test server).
func TestPutConfig_RequestShape(t *testing.T) {
	var gotMethod, gotPath string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotBody = readAll(t, r)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"applied_generation":3,"changed":true}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	b := apitypes.SignedBundle{FleetConfig: apitypes.FleetConfig{Generation: 3}}
	res, err := c.PutConfig(context.Background(), b)
	if err != nil {
		t.Fatal(err)
	}
	if gotMethod != "PUT" || gotPath != "/v1/agent/config" {
		t.Fatalf("got %s %s", gotMethod, gotPath)
	}
	if string(gotBody) == "" {
		t.Fatal("expected a body")
	}
	if res.AppliedGeneration != 3 || !res.Changed {
		t.Fatalf("got %+v", res)
	}
}

// TestPutNetwork_RequestShape verifies PUT /agent/network.
func TestPutNetwork_RequestShape(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"applied_generation":1,"changed":false}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	if _, err := c.PutNetwork(context.Background(), apitypes.SignedBundle{}); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/agent/network" {
		t.Fatalf("path = %q", gotPath)
	}
}

// TestPutBackupTargets_RequestShape verifies PUT /agent/backup-targets.
func TestPutBackupTargets_RequestShape(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(200)
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	if err := c.PutBackupTargets(context.Background(), apitypes.BackupTargetsRequest{}); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/agent/backup-targets" {
		t.Fatalf("path = %q", gotPath)
	}
}

// TestPutWebhooks_RequestShape verifies PUT /agent/webhooks.
func TestPutWebhooks_RequestShape(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(200)
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	if err := c.PutWebhooks(context.Background(), apitypes.WebhooksRequest{URL: "https://cp/webhook"}); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/agent/webhooks" {
		t.Fatalf("path = %q", gotPath)
	}
}

// TestUpgrade_RequestShape verifies POST /agent/upgrade.
func TestUpgrade_RequestShape(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"op-up","state":"succeeded"}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	op, err := c.Upgrade(context.Background(), apitypes.UpgradeRequest{Version: "v0.2.0"})
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/agent/upgrade" {
		t.Fatalf("path = %q", gotPath)
	}
	if op.ID != "op-up" {
		t.Fatalf("op id = %q", op.ID)
	}
}

// TestAgentLogs_RequestShape verifies that the agent's own logs come
// from GET /agent/logs, not from a deployment named "agent".
func TestAgentLogs_RequestShape(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = w.Write([]byte(`{"service":"scagent","stream":"stdout","line":"hello"}` + "\n"))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	ch, err := c.AgentLogs(context.Background(), LogOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/agent/logs" {
		t.Fatalf("path = %q", gotPath)
	}
	ll, ok := <-ch
	if !ok {
		t.Fatal("expected a log line")
	}
	if ll.Line != "hello" {
		t.Fatalf("line = %q", ll.Line)
	}
}
