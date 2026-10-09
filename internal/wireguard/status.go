// SPDX-License-Identifier: Apache-2.0

package wireguard

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Status is the tunnel state parsed from `wg show <if> dump`, joined
// with the configured peer names, tunnel IPs and api flags. Task 26
// maps it 1:1 to the GET /v1/agent/wireguard JSON (guide 6.3).
type Status struct {
	Interface  string
	TunnelIP   netip.Addr
	MTU        int
	ListenPort int
	Peers      []PeerStatus
}

// PeerStatus is one peer of the tunnel.
type PeerStatus struct {
	Name          string
	PublicKey     string
	TunnelIP      netip.Addr
	API           bool
	Endpoint      string
	LastHandshake time.Time // zero = never
	RxBytes       int64
	TxBytes       int64
}

// Healthy reports whether some peer handshook within the last 180 s
// (guide 6.3); false means the health endpoint reports tunnel_stale.
func (s Status) Healthy(now time.Time) bool {
	for _, p := range s.Peers {
		if !p.LastHandshake.IsZero() && now.Sub(p.LastHandshake) <= handshakeHealthyWindow {
			return true
		}
	}
	return false
}

// parseDump parses the tab-separated `wg show <if> dump` output:
// line 1 is interface/private-key/public-key/listen-port, then one line
// per peer: public-key/endpoint/allowed-ips/latest-handshake/rx/tx/
// keepalive. latest-handshake is a unix timestamp, 0 when never.
func parseDump(dump []byte, cfg Config, mtu int) (Status, error) {
	lines := strings.Split(strings.TrimSpace(string(dump)), "\n")
	if len(lines) == 0 || lines[0] == "" {
		return Status{}, fmt.Errorf("wireguard: empty wg dump")
	}
	header := strings.Split(lines[0], "\t")
	if len(header) < 4 {
		return Status{}, fmt.Errorf("wireguard: bad wg dump header %q", lines[0])
	}
	s := Status{
		Interface:  header[0],
		ListenPort: atoi(header[3]),
		MTU:        mtu,
	}
	if cfg.Address.IsValid() {
		s.TunnelIP = cfg.Address.Addr()
	}
	byKey := make(map[string]PeerConfig, len(cfg.Peers))
	for _, p := range cfg.Peers {
		byKey[p.PublicKey] = p
	}
	for _, line := range lines[1:] {
		f := strings.Split(line, "\t")
		// Real `wg show <if> dump` peer line has 8 columns:
		//   pubkey  preshared-key  endpoint  allowed-ips
		//   latest-handshake  transfer-rx  transfer-tx  persistent-keepalive
		if len(f) < 8 {
			continue
		}
		ps := PeerStatus{
			PublicKey: f[0],
			Endpoint:  f[2],
			RxBytes:   atoi64(f[5]),
			TxBytes:   atoi64(f[6]),
		}
		if hs, err := strconv.ParseInt(f[4], 10, 64); err == nil && hs > 0 {
			ps.LastHandshake = time.Unix(hs, 0).UTC()
		}
		if p, ok := byKey[f[0]]; ok {
			ps.Name = p.Name
			ps.TunnelIP = p.TunnelIP
			ps.API = p.API
		}
		s.Peers = append(s.Peers, ps)
	}
	return s, nil
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

func atoi64(s string) int64 {
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}
