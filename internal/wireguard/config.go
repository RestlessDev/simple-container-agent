// SPDX-License-Identifier: Apache-2.0

package wireguard

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/secret"
)

// ErrOverlayConflict is returned by Up when the overlay CIDR overlaps a
// local route or interface address: the tunnel must not come up.
var ErrOverlayConflict = errors.New("wireguard: overlay CIDR conflicts with a local route or address")

// Config is the full desired state of the agent's tunnel.
type Config struct {
	Interface  string // "wg-sca"
	PrivateKey secret.String
	Address    netip.Prefix // tunnel_ip/32
	Overlay    netip.Prefix // e.g. 10.77.0.0/16
	ListenPort int
	MTU        int // 0 = compute from the default-route NIC
	ClampMSS   bool
	Peers      []PeerConfig
}

// PeerConfig is one WireGuard peer (a proxy/api peer from the fleet
// config). AllowedIPs are derived: exactly TunnelIP/32, always.
type PeerConfig struct {
	Name      string
	PublicKey string
	TunnelIP  netip.Addr
	API       bool
	Endpoint  string // host:port, DNS ok; empty for peers without a dialed endpoint
	Keepalive time.Duration
}

// TunnelMTU returns the tunnel MTU for a NIC MTU: nicMTU-80, or 1420
// when the NIC MTU is unknown (1500-80).
func TunnelMTU(nicMTU int) int {
	if nicMTU <= 0 {
		return 1420
	}
	return nicMTU - 80
}

// RenderWgConf renders the wg(8) config for `wg syncconf <if> /dev/stdin`.
// It contains no Address/MTU lines (those are ip's job, not wg-quick's)
// and no DNS names: endpoints are taken from resolved, which maps peer
// name to the resolved address:port. The private key is inside the
// rendered text, so it must only ever be passed on stdin, never argv.
func RenderWgConf(c Config, resolved map[string]netip.AddrPort) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\n", c.PrivateKey.Reveal())
	if c.ListenPort > 0 {
		fmt.Fprintf(&b, "ListenPort = %d\n", c.ListenPort)
	}
	for _, p := range c.Peers {
		fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n", p.PublicKey, p.TunnelIP)
		if p.Keepalive > 0 {
			fmt.Fprintf(&b, "PersistentKeepalive = %d\n", int(p.Keepalive.Seconds()))
		}
		if p.Endpoint != "" {
			ep := p.Endpoint
			if r, ok := resolved[p.Name]; ok {
				ep = r.String()
			}
			fmt.Fprintf(&b, "Endpoint = %s\n", ep)
		}
	}
	return b.String()
}
