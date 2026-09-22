// SPDX-License-Identifier: Apache-2.0

package wireguard

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/secret"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
)

func testConfig() Config {
	return Config{
		Interface:  "wg-sca",
		PrivateKey: secret.String("aGVsbG8td29ybGQtcHJpdmF0ZS1rZXk="),
		Address:    netip.MustParsePrefix("10.77.0.7/32"),
		Overlay:    netip.MustParsePrefix("10.77.0.0/16"),
		ListenPort: 51820,
		MTU:        1420,
		ClampMSS:   true,
		Peers: []PeerConfig{
			{
				Name:      "core-1",
				PublicKey: "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZjAxMjM0NTY=",
				TunnelIP:  netip.MustParseAddr("10.77.1.5"),
				API:       true,
				Endpoint:  "198.51.100.10:51820",
				Keepalive: 25 * time.Second,
			},
			{
				Name:      "core-2",
				PublicKey: "YmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZjAxMjM0NTY3ODkw",
				TunnelIP:  netip.MustParseAddr("10.77.1.6"),
				API:       false,
				Keepalive: 25 * time.Second,
			},
		},
	}
}

func TestTunnelMTU_NICMinus80(t *testing.T) {
	cases := []struct {
		nic  int
		want int
	}{
		{1500, 1420},
		{1460, 1380},
		{0, 1420},
		{-1, 1420},
	}
	for _, c := range cases {
		if got := TunnelMTU(c.nic); got != c.want {
			t.Errorf("TunnelMTU(%d) = %d, want %d", c.nic, got, c.want)
		}
	}
}

func TestRenderWgConf_Golden(t *testing.T) {
	cfg := testConfig()
	got := RenderWgConf(cfg, map[string]netip.AddrPort{
		"core-1": netip.MustParseAddrPort("198.51.100.10:51820"),
	})
	testutil.Golden(t, "wgconf", []byte(got))
}

func TestRenderWgConf_AllowedIPsAreExactlyPeerTunnelIPSlash32(t *testing.T) {
	cfg := testConfig()
	got := RenderWgConf(cfg, nil)
	if strings.Contains(got, "10.77.0.0/16") {
		t.Fatalf("rendered config contains the overlay CIDR as AllowedIPs:\n%s", got)
	}
	if strings.Contains(got, "0.0.0.0/0") {
		t.Fatalf("rendered config contains 0.0.0.0/0:\n%s", got)
	}
	for _, p := range cfg.Peers {
		want := p.TunnelIP.String() + "/32"
		if !strings.Contains(got, "AllowedIPs = "+want) {
			t.Errorf("rendered config missing AllowedIPs = %s for peer %s:\n%s", want, p.Name, got)
		}
	}
}

func TestRenderWgConf_ResolvedEndpointReplacesDNSName(t *testing.T) {
	cfg := testConfig()
	cfg.Peers[0].Endpoint = "core.example.com:51820"
	got := RenderWgConf(cfg, map[string]netip.AddrPort{
		"core-1": netip.MustParseAddrPort("203.0.113.9:51820"),
	})
	if !strings.Contains(got, "Endpoint = 203.0.113.9:51820") {
		t.Fatalf("resolved endpoint not used:\n%s", got)
	}
	if strings.Contains(got, "core.example.com") {
		t.Fatalf("DNS name leaked into rendered config:\n%s", got)
	}
}

func TestRenderWgConf_NoEndpointForPeerWithoutOne(t *testing.T) {
	cfg := testConfig()
	for i := range cfg.Peers {
		cfg.Peers[i].Endpoint = ""
	}
	got := RenderWgConf(cfg, nil)
	if strings.Contains(got, "Endpoint = ") {
		t.Fatalf("peer without an endpoint got one:\n%s", got)
	}
}

func TestRenderWgConf_KeyPresentInTextButNotInArgs(t *testing.T) {
	// The private key must live in the rendered text (stdin) and never in
	// argv; the argv assertion lives in manager_test where commands run.
	cfg := testConfig()
	got := RenderWgConf(cfg, nil)
	if !strings.Contains(got, cfg.PrivateKey.Reveal()) {
		t.Fatalf("rendered config missing private key:\n%s", got)
	}
}
