// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/cpkit"
)

// adminHandler serves the fake CP's admin API under /admin/.
func (s *server) adminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/agents", s.adminAgents)
	mux.HandleFunc("/admin/agents/", s.adminAgent)
	mux.HandleFunc("/admin/codes", s.adminCodes)
	return mux
}

// adminCodes handles POST /admin/codes: issue a fresh, unused setup code
// (guide §4. omnibus; the harness and e2e use it to enroll an agent). The
// optional JSON body may set a TTL; the CP's publicURL is embedded as the
// code's u field.
func (s *server) adminCodes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	ttl := time.Hour
	if r.Body != nil {
		var body struct {
			TTL time.Duration `json:"ttl"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err == nil && body.TTL > 0 {
			ttl = body.TTL
		}
	}
	code, exp, err := s.codes.Issue(context.Background(), cpkit.IssueOptions{TTL: ttl, BaseURL: s.publicURL, TLSPin: s.serverPin})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "codes: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"code": code, "expires": exp.Format(time.RFC3339)})
}

// adminAgents handles GET /admin/agents (list) and DELETE /admin/agents/{id}.
func (s *server) adminAgents(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		recs := s.store.list()
		items := make([]adminAgentView, 0, len(recs))
		for _, rec := range recs {
			items = append(items, adminAgentView{
				AgentID:      rec.AgentID,
				MachineID:    rec.MachineID,
				TunnelIP:     rec.TunnelIP,
				Version:      rec.Version,
				TLSSPKI:      rec.TLSSPKI,
				RegisteredAt: rec.RegisteredAt,
				LastSeen:     lastSeen(rec),
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
	case http.MethodDelete:
		id := strings.TrimPrefix(r.URL.Path, "/admin/agents/")
		if id == "" {
			writeErr(w, http.StatusBadRequest, "agent id required")
			return
		}
		s.store.delete(id)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// adminAgent handles GET/DELETE /admin/agents/{id} and the sub-resources
// config, events and webhook.
func (s *server) adminAgent(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/admin/agents/")
	parts := strings.SplitN(rest, "/", 2)
	id := parts[0]
	if id == "" {
		writeErr(w, http.StatusBadRequest, "agent id required")
		return
	}
	rec, ok, _ := s.store.Get(context.Background(), id)
	if !ok {
		writeErr(w, http.StatusNotFound, "unknown agent")
		return
	}
	sub := ""
	if len(parts) == 2 {
		sub = parts[1]
	}
	switch sub {
	case "":
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, adminAgentView{
				AgentID:      rec.AgentID,
				MachineID:    rec.MachineID,
				TunnelIP:     rec.TunnelIP,
				Version:      rec.Version,
				RegisteredAt: rec.RegisteredAt,
				LastSeen:     lastSeen(rec),
			})
		case http.MethodDelete:
			s.store.delete(id)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	case "config":
		s.adminConfig(w, r, id)
	case "events":
		s.adminEvents(w, r, id)
	case "webhook":
		s.adminWebhook(w, r, id)
	default:
		writeErr(w, http.StatusNotFound, "unknown sub-resource")
	}
}

// adminConfig handles GET/PUT /admin/agents/{id}/config.
func (s *server) adminConfig(w http.ResponseWriter, r *http.Request, id string) {
	switch r.Method {
	case http.MethodGet:
		b, ok, _ := s.store.Config(context.Background(), id)
		if !ok {
			writeErr(w, http.StatusNotFound, "no config")
			return
		}
		writeJSON(w, http.StatusOK, b)
	case http.MethodPut:
		var b apitypes.SignedBundle
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			writeErr(w, http.StatusBadRequest, "bad bundle: "+err.Error())
			return
		}
		s.store.setConfig(id, b)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// adminEvents handles GET /admin/agents/{id}/events.
func (s *server) adminEvents(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	s.muEvents.Lock()
	evs := append([]apitypes.Event(nil), s.events[id]...)
	s.muEvents.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"items": evs})
}

// adminWebhook handles POST /admin/agents/{id}/webhook: deliver a batch
// of events to the agent's webhook URL.
func (s *server) adminWebhook(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Events []apitypes.Event `json:"events"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad body: "+err.Error())
		return
	}
	if err := s.deliverWebhook(id, req.Events); err != nil {
		writeErr(w, http.StatusBadGateway, "webhook delivery failed: "+err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// adminAgentView is the admin API's agent summary.
type adminAgentView struct {
	AgentID      string     `json:"agent_id"`
	MachineID    string     `json:"machine_id"`
	TunnelIP     string     `json:"tunnel_ip"`
	Version      string     `json:"version"`
	TLSSPKI      string     `json:"tls_spki"`
	RegisteredAt time.Time  `json:"registered_at"`
	LastSeen     *time.Time `json:"last_seen"`
}

// lastSeen returns the agent's last heartbeat time, if any.
func lastSeen(rec cpkit.AgentRecord) *time.Time {
	if rec.LastHeartbeat == nil {
		return nil
	}
	t := rec.LastHeartbeat.Time
	return &t
}

// writeJSON writes v as JSON with the given status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeErr writes an error body.
func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"code": "admin_error", "message": msg}})
}
