// SPDX-License-Identifier: Apache-2.0

package agentapi

import (
	"net/http"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// getHostRestart handles GET /v1/agent/host-restart (guide §18.6).
func (h *handlers) getHostRestart(w http.ResponseWriter, r *http.Request) {
	st, err := h.d.HostRestart.Status(r.Context())
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	apiserver.WriteJSON(w, http.StatusOK, st)
}

// putHostRestart handles PUT /v1/agent/host-restart (guide §18.6): move the
// planned restart, normally to delay it.
func (h *handlers) putHostRestart(w http.ResponseWriter, r *http.Request) {
	var req apitypes.HostRestartRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if req.ScheduledAt.IsZero() {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest, "scheduled_at is required").
			WithDetails("parameter", "scheduled_at"))
		return
	}
	st, err := h.d.HostRestart.Schedule(r.Context(), req.ScheduledAt)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	apiserver.WriteJSON(w, http.StatusOK, st)
}
