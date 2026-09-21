// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"testing"
)

func TestProxyEntry_ExactlyOneShape(t *testing.T) {
	valid := []ProxyEntry{
		{Name: "core-1", WGPublicKey: "R7/pFlvCySvXujLmjjEa7PweHX61GjSclij11C8eyHI=", TunnelIP: "10.77.1.5", API: true},
		{Name: "edge-eu-1", WGPublicKey: "tJrNgm49zCa/atlY/G+M7f755I/ZbocYsVBbej7SwOE=", TunnelIP: "10.77.2.5"},
		{CIDR: "198.51.100.0/24"},
		{Host: "proxy.example.com"},
	}
	for _, p := range valid {
		if err := p.Validate(); err != nil {
			t.Errorf("Validate(%+v) = %v, want nil", p, err)
		}
	}
	invalid := []ProxyEntry{
		{},
		{Name: "core-1"}, // incomplete wireguard shape
		{Name: "core-1", WGPublicKey: "x", TunnelIP: "10.77.1.5", CIDR: "10.0.0.0/8"},
		{CIDR: "10.0.0.0/8", Host: "proxy.example.com"},
		{Name: "core-1", WGPublicKey: "x", TunnelIP: "10.77.1.5", Host: "proxy.example.com"},
	}
	for _, p := range invalid {
		if err := p.Validate(); err == nil {
			t.Errorf("Validate(%+v) = nil, want error", p)
		}
	}
}
