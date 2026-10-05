// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func writePeerFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestParsePeerFile_Valid(t *testing.T) {
	dir := t.TempDir()
	path := writePeerFile(t, dir, "agt_1.conf", `# agent agt_1
[Peer]
PublicKey = base64pubkey
AllowedIPs = 10.77.0.7/32
PersistentKeepalive = 25
`)
	p, err := parsePeerFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if p.PublicKey != "base64pubkey" {
		t.Errorf("PublicKey = %q", p.PublicKey)
	}
	if len(p.AllowedIPs) != 1 || p.AllowedIPs[0].String() != "10.77.0.7/32" {
		t.Errorf("AllowedIPs = %v", p.AllowedIPs)
	}
	if p.PersistentKeepalive != 25 {
		t.Errorf("PersistentKeepalive = %d", p.PersistentKeepalive)
	}
}

func TestParsePeerFile_MissingKey(t *testing.T) {
	dir := t.TempDir()
	path := writePeerFile(t, dir, "agt_1.conf", `[Peer]
AllowedIPs = 10.77.0.7/32
`)
	if _, err := parsePeerFile(path); err == nil {
		t.Fatal("expected error for missing PublicKey")
	}
}

func TestParsePeerFile_BadCIDR(t *testing.T) {
	dir := t.TempDir()
	path := writePeerFile(t, dir, "agt_1.conf", `[Peer]
PublicKey = k
AllowedIPs = not-a-cidr
`)
	if _, err := parsePeerFile(path); err == nil {
		t.Fatal("expected error for bad CIDR")
	}
}

func TestParsePeerFile_MultiplePeersInOneFile(t *testing.T) {
	dir := t.TempDir()
	path := writePeerFile(t, dir, "agt_1.conf", `[Peer]
PublicKey = k1
AllowedIPs = 10.77.0.7/32

[Peer]
PublicKey = k2
AllowedIPs = 10.77.0.8/32
`)
	if _, err := parsePeerFile(path); err == nil {
		t.Fatal("expected error for multiple peers in one file")
	}
}

func TestParsePeerFile_EndpointRejected(t *testing.T) {
	dir := t.TempDir()
	path := writePeerFile(t, dir, "agt_1.conf", `[Peer]
PublicKey = k
AllowedIPs = 10.77.0.7/32
Endpoint = 1.2.3.4:51820
`)
	if _, err := parsePeerFile(path); err == nil {
		t.Fatal("expected error for Endpoint")
	}
}

func TestParsePeerFile_AllowedIPsMustBeSingleHost32(t *testing.T) {
	dir := t.TempDir()
	path := writePeerFile(t, dir, "agt_1.conf", `[Peer]
PublicKey = k
AllowedIPs = 10.77.0.0/16
`)
	if _, err := parsePeerFile(path); err == nil {
		t.Fatal("expected error for non-/32 AllowedIPs")
	}
}

func TestRenderSyncConf_Golden(t *testing.T) {
	peers := []peer{
		{PublicKey: "k2", AllowedIPs: mustPrefixes("10.77.0.8/32"), PersistentKeepalive: 25},
		{PublicKey: "k1", AllowedIPs: mustPrefixes("10.77.0.7/32")},
	}
	got := renderSyncConf("privkey", 51820, peers)
	want := `[Interface]
PrivateKey = privkey
ListenPort = 51820

[Peer]
PublicKey = k1
AllowedIPs = 10.77.0.7/32

[Peer]
PublicKey = k2
AllowedIPs = 10.77.0.8/32
PersistentKeepalive = 25

`
	if got != want {
		t.Errorf("renderSyncConf:\n%s\nwant:\n%s", got, want)
	}
}

func TestPeerSetKey_StableOrdering(t *testing.T) {
	a := []peer{{PublicKey: "k2", AllowedIPs: mustPrefixes("10.77.0.8/32")}, {PublicKey: "k1", AllowedIPs: mustPrefixes("10.77.0.7/32")}}
	b := []peer{{PublicKey: "k1", AllowedIPs: mustPrefixes("10.77.0.7/32")}, {PublicKey: "k2", AllowedIPs: mustPrefixes("10.77.0.8/32")}}
	if peerSetKey(a) != peerSetKey(b) {
		t.Error("peerSetKey is not order-independent")
	}
}

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}
