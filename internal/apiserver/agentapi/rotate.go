// SPDX-License-Identifier: Apache-2.0

package agentapi

import (
	"net/http"

	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
)

// rotateKey handles POST /v1/agent/rotate-key (guide §10.6): rotate
// the agent's identity keys. The response (with the new tls_spki pin)
// is written and flushed before the swap callback makes the new TLS
// certificate live, so a client that reads the response is never
// locked out by the very rotation it requested.
func (h *handlers) rotateKey(w http.ResponseWriter, r *http.Request) {
	resp, swap, err := h.d.Rotator.Rotate(r.Context())
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	apiserver.WriteJSON(w, http.StatusOK, resp)
	_ = http.NewResponseController(w).Flush()
	swap()
}
