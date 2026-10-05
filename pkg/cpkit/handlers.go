// SPDX-License-Identifier: Apache-2.0

package cpkit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// HeartbeatHandler returns the handler for POST /api/agents/{agent_id}/heartbeat
// (guide §5.3). The request is verified with ver; the body is an
// apitypes.Heartbeat whose agent_id must equal the path. It stores the
// heartbeat and replies {"latest_generation": N} (N from the callback;
// omitted when unknown).
func HeartbeatHandler(s AgentStore, latestGeneration func(ctx context.Context, agentID string) int64, ver AgentVerifier) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agentID := pathAgentID(r)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			writeError(w, apierr.NewCode(apierr.InvalidBody, "invalid body"))
			return
		}
		keyID, err := ver.VerifyAgentRequest(r, body)
		if err != nil {
			writeUnauthorized(w, err)
			return
		}
		if keyID != agentID {
			writeError(w, apierr.NewCode(apierr.InvalidRequest, "agent_id mismatch"))
			return
		}
		var hb apitypes.Heartbeat
		if err := json.Unmarshal(body, &hb); err != nil {
			writeError(w, apierr.NewCode(apierr.InvalidBody, "invalid body"))
			return
		}
		if hb.AgentID != agentID {
			writeError(w, apierr.NewCode(apierr.InvalidRequest, "agent_id mismatch"))
			return
		}
		if err := s.RecordHeartbeat(r.Context(), agentID, hb); err != nil {
			writeError(w, apierr.NewCode(apierr.Internal, "internal error"))
			return
		}
		resp := apitypes.HeartbeatResponse{}
		if gen := latestGeneration(r.Context(), agentID); gen > 0 {
			resp.LatestGeneration = &gen
		}
		writeJSON(w, http.StatusOK, resp)
	})
}

// ConfigHandler returns the handler for GET /api/agents/{agent_id}/config
// (guide §5.3). The request is verified with ver (empty body hash); it
// returns the current signed bundle with an ETag, and 304 when
// If-None-Match matches. Unknown agents get 404.
func ConfigHandler(p ConfigProvider, ver AgentVerifier) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agentID := pathAgentID(r)
		keyID, err := ver.VerifyAgentRequest(r, nil)
		if err != nil {
			writeUnauthorized(w, err)
			return
		}
		if keyID != agentID {
			writeError(w, apierr.NewCode(apierr.InvalidRequest, "agent_id mismatch"))
			return
		}
		bundle, ok, err := p.Config(r.Context(), agentID)
		if err != nil {
			writeError(w, apierr.NewCode(apierr.Internal, "internal error"))
			return
		}
		if !ok {
			writeError(w, apierr.NewCode(apierr.NotFound, "agent not found"))
			return
		}
		raw, err := json.Marshal(bundle)
		if err != nil {
			writeError(w, apierr.NewCode(apierr.Internal, "internal error"))
			return
		}
		etag := etagOf(raw)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	})
}

// pathAgentID extracts the {agent_id} path segment.
func pathAgentID(r *http.Request) string {
	// The path is /api/agents/{agent_id}/heartbeat or /config.
	// Split and take the segment after "agents".
	parts := splitPath(r.URL.Path)
	for i, p := range parts {
		if p == "agents" && i+1 < len(parts) {
			return parts[i+1]
		}
	}
	return ""
}

func splitPath(p string) []string {
	var out []string
	cur := ""
	for _, c := range p {
		if c == '/' {
			if cur != "" {
				out = append(out, cur)
				cur = ""
			}
		} else {
			cur += string(c)
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func etagOf(raw []byte) string {
	sum := sha256.Sum256(raw)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func writeUnauthorized(w http.ResponseWriter, err error) {
	reason := "signature"
	if r, ok := IsVerifyError(err); ok {
		reason = r
	}
	writeError(w, apierr.NewCode(apierr.Unauthorized, "authentication failed").WithDetails("reason", reason))
}
