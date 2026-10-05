// SPDX-License-Identifier: Apache-2.0

package agentapi

import (
	"net/http"

	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// info handles GET /v1/agent/info (guide §10.1): identity, version,
// uptime, labels, keys, tunnel mode, capabilities, features and host
// facts. It is served even while the agent is not ready.
func (h *handlers) info(w http.ResponseWriter, r *http.Request) {
	now := h.d.Clock.Now()
	info := apitypes.AgentInfo{
		AgentID:           h.d.Identity.AgentID(),
		Version:           h.d.Version,
		APIVersions:       []string{"v1"},
		Time:              now,
		UptimeS:           int64(now.Sub(h.d.Identity.StartedAt()).Seconds()),
		Labels:            h.d.Identity.Labels(),
		PublicKeys:        h.d.Identity.PublicKeys(),
		Tunnel:            h.d.Identity.Tunnel(),
		Capabilities:      h.d.Features.Capabilities(),
		Features:          h.d.Features.Features(),
		Host:              h.d.Identity.Host(),
		AppliedGeneration: h.d.Identity.AppliedGeneration(),
	}
	apiserver.WriteJSON(w, http.StatusOK, info)
}
