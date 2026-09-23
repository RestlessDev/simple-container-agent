// SPDX-License-Identifier: Apache-2.0

// Package agentapi serves the /v1/agent/* endpoints (guide §10).
package agentapi

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/code/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// Deps is what the agent endpoints need.
type Deps struct {
	State *state.Store
	Log   *slog.Logger
}

// Register wires the agent endpoints onto the server.
func Register(s *apiserver.Server, d Deps) {
	h := &handlers{d: d}
	s.HandleFunc("PUT /v1/agent/webhooks", h.putWebhooks, apiserver.RequireRole(sign.RoleAdmin))
}

type handlers struct{ d Deps }

// putWebhooks handles PUT /v1/agent/webhooks (guide §10.5): register
// the event webhook URL. Idempotent; 200 with the stored {url, events}.
func (h *handlers) putWebhooks(w http.ResponseWriter, r *http.Request) {
	var req apitypes.WebhooksRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidBody, "invalid body"))
		return
	}
	if req.URL == "" {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest, "url is required").WithDetails("parameter", "url"))
		return
	}
	u, err := url.Parse(req.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest, "url must be https").WithDetails("parameter", "url"))
		return
	}
	events := req.Events
	if len(events) == 0 {
		events = []string{"*"}
	}
	for _, e := range events {
		if e != "*" && !knownEventType(e) {
			apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest, "unknown event type").WithDetails("parameter", "events"))
			return
		}
	}
	cfg := state.WebhookConfig{URL: req.URL, Events: events}
	if err := h.d.State.SetWebhookConfig(r.Context(), cfg); err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	apiserver.WriteJSON(w, http.StatusOK, apitypes.WebhooksRequest{URL: cfg.URL, Events: cfg.Events})
}

// knownEventType reports whether typ is a guide §15.3 event type.
func knownEventType(typ string) bool {
	switch typ {
	case apitypes.EventDeploymentCreated, apitypes.EventDeploymentStateChanged,
		apitypes.EventDeploymentDeleted, apitypes.EventDeploymentPortsChanged,
		apitypes.EventOperationFinished, apitypes.EventServiceStarted,
		apitypes.EventServiceDied, apitypes.EventServiceOOM,
		apitypes.EventServiceUnhealthy, apitypes.EventServiceCrashloop,
		apitypes.EventQuotaExceeded, apitypes.EventHostDiskLow,
		apitypes.EventBackupCompleted, apitypes.EventBackupFailed,
		apitypes.EventConfigApplied, apitypes.EventAgentUpgraded:
		return true
	}
	return false
}
