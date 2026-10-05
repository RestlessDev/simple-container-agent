// SPDX-License-Identifier: Apache-2.0

package agentapi

import (
	"net/http"

	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
)

// health handles GET /v1/agent/health (guide §10.2): the agent's own
// health, ok|degraded|failing with per-check detail. It is served even
// while the agent is not ready, so the control plane can distinguish a
// dead agent from a degraded one.
func (h *handlers) health(w http.ResponseWriter, r *http.Request) {
	apiserver.WriteJSON(w, http.StatusOK, h.d.Health.Health(r.Context()))
}
