// SPDX-License-Identifier: Apache-2.0

package agentapi

import (
	"net/http"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/wireguard"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// wireguard handles GET /v1/agent/wireguard (guide §6.3): the tunnel
// state mapped 1:1 from the wireguard package. In direct mode there is
// no interface and the source answers not_found.
func (h *handlers) wireguard(w http.ResponseWriter, r *http.Request) {
	st, err := h.d.WG.Status(r.Context())
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	apiserver.WriteJSON(w, http.StatusOK, toWireGuardAPI(st))
}

// toWireGuardAPI maps the wireguard.Status onto the guide §6.3 shape.
func toWireGuardAPI(s wireguard.Status) apitypes.WireGuardStatus {
	out := apitypes.WireGuardStatus{
		Interface:  s.Interface,
		TunnelIP:   s.TunnelIP.String(),
		MTU:        s.MTU,
		ListenPort: s.ListenPort,
	}
	for _, p := range s.Peers {
		var last *time.Time
		if !p.LastHandshake.IsZero() {
			t := p.LastHandshake
			last = &t
		}
		out.Peers = append(out.Peers, apitypes.WGPeerStatus{
			Name:          p.Name,
			PublicKey:     p.PublicKey,
			TunnelIP:      p.TunnelIP.String(),
			API:           p.API,
			Endpoint:      p.Endpoint,
			LastHandshake: last,
			RxBytes:       p.RxBytes,
			TxBytes:       p.TxBytes,
		})
	}
	return out
}
