// SPDX-License-Identifier: Apache-2.0

package agentapi

import (
	"net/http"

	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// upgrade handles POST /v1/agent/upgrade (guide §10.7): start a
// self-update. The Upgrader validates synchronously (returning a coded
// 400/422 on a bad field) and, if valid, starts an agent.upgrade
// operation (202 + Location).
func (h *handlers) upgrade(w http.ResponseWriter, r *http.Request) {
	var req apitypes.UpgradeRequest
	if !decodeBody(w, r, &req) {
		return
	}
	op, err := h.d.Upgrader.Upgrade(r.Context(), req)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	writeOperation(w, r, op)
}
