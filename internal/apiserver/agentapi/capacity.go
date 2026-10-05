// SPDX-License-Identifier: Apache-2.0

package agentapi

import (
	"net/http"

	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
)

// capacity handles GET /v1/agent/capacity (guide §14.1): the host
// capacity snapshot, mapped 1:1 onto the guide shape by the capacity
// package.
func (h *handlers) capacity(w http.ResponseWriter, r *http.Request) {
	snap, err := h.d.Capacity.Snapshot(r.Context())
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	apiserver.WriteJSON(w, http.StatusOK, snap.ToAPI())
}
