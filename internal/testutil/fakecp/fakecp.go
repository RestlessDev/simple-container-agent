// SPDX-License-Identifier: Apache-2.0

// Package fakecp is a tiny in-process control plane used by the
// register/heartbeat/config-pull unit tests (task 41 grows it into
// cmd/fakecp).
package fakecp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// Server is a fake CP with pluggable handlers for the three agent→CP
// endpoints.
type Server struct {
	t *testing.T
	// RegisterHandler, HeartbeatHandler and ConfigHandler default to
	// canned success responses; tests override them.
	RegisterHandler  func(w http.ResponseWriter, r *http.Request)
	HeartbeatHandler func(w http.ResponseWriter, r *http.Request)
	ConfigHandler    func(w http.ResponseWriter, r *http.Request)

	mu        sync.Mutex
	register  []apitypes.RegisterRequest
	heartbeat []apitypes.Heartbeat
	configs   []*http.Request
	hsrv      *httptest.Server
}

// New starts a fake CP server.
func New(t *testing.T) *Server {
	t.Helper()
	s := &Server{t: t}
	s.hsrv = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.hsrv.Close)
	return s
}

// URL is the CP base URL.
func (s *Server) URL() string { return s.hsrv.URL }

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/api/agents/register":
		var req apitypes.RegisterRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		s.mu.Lock()
		s.register = append(s.register, req)
		s.mu.Unlock()
		if s.RegisterHandler != nil {
			s.RegisterHandler(w, r)
			return
		}
		writeJSON(w, http.StatusOK, apitypes.RegisterResponse{
			AgentID:            "agt_01HZXK3M9P",
			CP:                 apitypes.CPInfo{Keys: []apitypes.CPKey{{ID: "cp1", Ed25519: "AAAA", Role: "admin"}}},
			Tunnel:             apitypes.RegisterTunnel{IP: "10.8.0.2", OverlayCIDR: "10.8.0.0/16", Mode: "wireguard"},
			HeartbeatIntervalS: 30,
		})
	case r.URL.Path == "/api/agents/agt_01HZXK3M9P/heartbeat":
		if s.HeartbeatHandler != nil {
			s.HeartbeatHandler(w, r)
			return
		}
		var hb apitypes.Heartbeat
		_ = json.NewDecoder(r.Body).Decode(&hb)
		s.mu.Lock()
		s.heartbeat = append(s.heartbeat, hb)
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/api/agents/agt_01HZXK3M9P/config":
		if s.ConfigHandler != nil {
			s.ConfigHandler(w, r)
			return
		}
		s.mu.Lock()
		s.configs = append(s.configs, r.Clone(r.Context()))
		s.mu.Unlock()
		w.WriteHeader(http.StatusNotModified)
	default:
		http.NotFound(w, r)
	}
}

// RegisterRequests returns the registration bodies received.
func (s *Server) RegisterRequests() []apitypes.RegisterRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]apitypes.RegisterRequest(nil), s.register...)
}

// Heartbeats returns the heartbeat bodies received.
func (s *Server) Heartbeats() []apitypes.Heartbeat {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]apitypes.Heartbeat(nil), s.heartbeat...)
}

// ConfigRequests returns the config requests received.
func (s *Server) ConfigRequests() []*http.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*http.Request(nil), s.configs...)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
