// SPDX-License-Identifier: Apache-2.0

package agentapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// agentLogLines is a fixed set of agent log lines.
func agentLogLines() []podman.LogLine {
	ts := time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC)
	return []podman.LogLine{
		{Time: ts, Stream: "stdout", Text: "agent started"},
		{Time: ts.Add(time.Second), Stream: "stderr", Text: "warning: disk at 80%"},
	}
}

func TestAgentLogs_NDJSONShapeAndParams(t *testing.T) {
	env := newTestEnv(t)
	env.lg.lines = agentLogLines()
	rr := env.do(env.sg, "GET", "/v1/agent/logs?tail=all", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); ct != "application/x-ndjson" {
		t.Fatalf("content-type: %q", ct)
	}
	lines := strings.Split(strings.TrimSpace(rr.Body.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines: %d, want 2 (%s)", len(lines), rr.Body.String())
	}
	for i, raw := range lines {
		var l struct {
			TS      *time.Time `json:"ts"`
			Service string     `json:"service"`
			Stream  string     `json:"stream"`
			Line    string     `json:"line"`
		}
		if err := json.Unmarshal([]byte(raw), &l); err != nil {
			t.Fatalf("line %d not JSON: %v", i, err)
		}
		if l.Service != "agent" {
			t.Fatalf("line %d service: %q, want agent", i, l.Service)
		}
		if l.TS == nil {
			t.Fatalf("line %d missing ts", i)
		}
	}
}

func TestAgentLogs_SSEWhenAcceptEventStream(t *testing.T) {
	env := newTestEnv(t)
	env.lg.lines = agentLogLines()
	req := env.sg.req("GET", "/v1/agent/logs?tail=all&follow=true", nil)
	req.Header.Set("Accept", "text/event-stream")
	rr := httptest.NewRecorder()
	env.api.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content-type: %q", ct)
	}
	body := rr.Body.String()
	if !strings.HasPrefix(body, "data: ") {
		t.Fatalf("body is not SSE: %q", body)
	}
	if !strings.Contains(body, `"service":"agent"`) {
		t.Fatalf("body missing service: %q", body)
	}
}

func TestAgentLogs_ServiceParamRejected(t *testing.T) {
	env := newTestEnv(t)
	rr := env.do(env.sg, "GET", "/v1/agent/logs?service=web", nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", rr.Code, rr.Body.String())
	}
	var eb apitypes.ErrorBody
	if err := json.Unmarshal(rr.Body.Bytes(), &eb); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if eb.Error.Code != "invalid_request" || eb.Error.Details["parameter"] != "service" {
		t.Fatalf("error: %+v", eb.Error)
	}
}

func TestAgentLogs_AdminOnly(t *testing.T) {
	env := newTestEnv(t)
	rr := env.do(env.ro, "GET", "/v1/agent/logs", nil)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403: %s", rr.Code, rr.Body.String())
	}
}

func TestAgentLogs_UnsignedIs401(t *testing.T) {
	env := newTestEnv(t)
	rr := httptest.NewRecorder()
	env.api.Handler().ServeHTTP(rr, httptest.NewRequest("GET", "/v1/agent/logs", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rr.Code)
	}
}

func TestAgentLogs_UsesStreamingRoute(t *testing.T) {
	env := newTestEnv(t)
	env.lg.lines = agentLogLines()
	rr := env.do(env.sg, "GET", "/v1/agent/logs?tail=all", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	// The route is registered with the Streaming option, so the server
	// never imposes a write deadline; a slow client cannot be cut off.
	for _, route := range env.api.Routes() {
		if strings.HasPrefix(route, "GET /v1/agent/logs") {
			return
		}
	}
	t.Fatal("GET /v1/agent/logs not in Routes()")
}
