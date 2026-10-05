// SPDX-License-Identifier: Apache-2.0

package agentapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/wireguard"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func TestWireGuard_Shape(t *testing.T) {
	env := newTestEnv(t)
	last := time.Date(2026, 9, 20, 15, 4, 20, 0, time.UTC)
	env.wg.st = wireguard.Status{
		Interface: "sca0", TunnelIP: mustAddr("10.42.0.1"), MTU: 1420, ListenPort: 51820,
		Peers: []wireguard.PeerStatus{
			{Name: "cp-1", PublicKey: "peer-pub-1", TunnelIP: mustAddr("10.42.0.2"), API: true,
				Endpoint: "203.0.113.5:51820", LastHandshake: last, RxBytes: 1024, TxBytes: 2048},
		},
	}
	rr := env.do(env.sg, "GET", "/v1/agent/wireguard", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	var wg apitypes.WireGuardStatus
	if err := json.Unmarshal(rr.Body.Bytes(), &wg); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if wg.Interface != "sca0" || wg.TunnelIP != "10.42.0.1" || wg.MTU != 1420 || wg.ListenPort != 51820 {
		t.Fatalf("interface fields: %+v", wg)
	}
	if len(wg.Peers) != 1 {
		t.Fatalf("peers: %d", len(wg.Peers))
	}
	p := wg.Peers[0]
	if p.Name != "cp-1" || p.PublicKey != "peer-pub-1" || p.TunnelIP != "10.42.0.2" || !p.API {
		t.Fatalf("peer: %+v", p)
	}
	if p.Endpoint != "203.0.113.5:51820" || p.RxBytes != 1024 || p.TxBytes != 2048 {
		t.Fatalf("peer stats: %+v", p)
	}
	if p.LastHandshake == nil || !p.LastHandshake.Equal(last) {
		t.Fatalf("last_handshake: %v", p.LastHandshake)
	}
}

func TestWireGuard_DirectModeIs404NotFound(t *testing.T) {
	env := newTestEnv(t)
	env.wg.err = apierr.NewCode(apierr.NotFound, "wireguard is not configured")
	rr := env.do(env.sg, "GET", "/v1/agent/wireguard", nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404: %s", rr.Code, rr.Body.String())
	}
	var eb apitypes.ErrorBody
	if err := json.Unmarshal(rr.Body.Bytes(), &eb); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if eb.Error.Code != apierr.NotFound {
		t.Fatalf("code: %q", eb.Error.Code)
	}
}

func TestWireGuard_ReadOnlyAllowed(t *testing.T) {
	env := newTestEnv(t)
	rr := env.do(env.ro, "GET", "/v1/agent/wireguard", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
}

func TestWireGuard_UnsignedIs401(t *testing.T) {
	env := newTestEnv(t)
	rr := httptest.NewRecorder()
	env.api.Handler().ServeHTTP(rr, httptest.NewRequest("GET", "/v1/agent/wireguard", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rr.Code)
	}
}
