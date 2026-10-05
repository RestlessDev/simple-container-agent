// SPDX-License-Identifier: Apache-2.0

package agentapi

import (
	"crypto/subtle"
	"net/http"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// decommission handles POST /v1/agent/decommission (guide §10.8):
// stop everything and wipe the agent. The body must confirm the agent
// id; the comparison is constant-time. The operation has no
// deployment_id.
func (h *handlers) decommission(w http.ResponseWriter, r *http.Request) {
	var req apitypes.DecommissionRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if !confirmMatches(req.Confirm, h.d.Identity.AgentID()) {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest,
			"confirm must match the agent id").
			WithDetails("parameter", "confirm"))
		return
	}
	op, err := h.d.Decommission.Decommission(r.Context())
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	writeOperation(w, r, op)
}

// confirmMatches compares two strings in constant time; differing
// lengths fail fast without leaking the length of the agent id.
func confirmMatches(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// writeOperation writes the 202 + Operation response with the Location
// header (guide §9.3).
func writeOperation(w http.ResponseWriter, r *http.Request, op apitypes.Operation) {
	w.Header().Set("Location", "/v1/operations/"+op.ID)
	apiserver.WriteJSON(w, http.StatusAccepted, op)
}

// decodeBody decodes the request body strictly (unknown fields
// rejected, 1 MiB limit).
func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	return apiserver.DecodeJSON(w, r, v)
}
