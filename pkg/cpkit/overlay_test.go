// SPDX-License-Identifier: Apache-2.0

package cpkit

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// memAllocStore is an in-memory AllocStore for tests.
type memAllocStore struct {
	m map[string]string
}

func newMemAllocStore() *memAllocStore { return &memAllocStore{m: map[string]string{}} }

func (s *memAllocStore) Get(_ context.Context, agentID string) (string, bool, error) {
	v, ok := s.m[agentID]
	return v, ok, nil
}
func (s *memAllocStore) Set(_ context.Context, agentID, addr string) error {
	s.m[agentID] = addr
	return nil
}
func (s *memAllocStore) Release(_ context.Context, agentID string) error {
	delete(s.m, agentID)
	return nil
}
func (s *memAllocStore) All(_ context.Context) (map[string]string, error) {
	out := make(map[string]string, len(s.m))
	for k, v := range s.m {
		out[k] = v
	}
	return out, nil
}

func TestOverlayAllocator_CountsUpFromDotOneSkippingReserved(t *testing.T) {
	cidr := netip.MustParsePrefix("10.77.0.0/16")
	reserved := []netip.Addr{netip.MustParseAddr("10.77.1.5")}
	a := NewOverlayAllocator(cidr, reserved, newMemAllocStore())
	ctx := context.Background()

	ip1, err := a.Allocate(ctx, "agt_a")
	if err != nil {
		t.Fatal(err)
	}
	if ip1.String() != "10.77.0.1" {
		t.Errorf("first = %s, want 10.77.0.1", ip1)
	}
	ip2, err := a.Allocate(ctx, "agt_b")
	if err != nil {
		t.Fatal(err)
	}
	if ip2.String() != "10.77.0.2" {
		t.Errorf("second = %s, want 10.77.0.2", ip2)
	}
}

func TestOverlayAllocator_StableAndPersistent(t *testing.T) {
	cidr := netip.MustParsePrefix("10.77.0.0/16")
	store := newMemAllocStore()
	a := NewOverlayAllocator(cidr, nil, store)
	ctx := context.Background()
	ip1, _ := a.Allocate(ctx, "agt_a")
	ip2, _ := a.Allocate(ctx, "agt_a") // same agent again
	if ip1 != ip2 {
		t.Errorf("same agent got different addresses: %s vs %s", ip1, ip2)
	}
	// A fresh allocator over the same store returns the same address.
	a2 := NewOverlayAllocator(cidr, nil, store)
	ip3, _ := a2.Allocate(ctx, "agt_a")
	if ip3 != ip1 {
		t.Errorf("fresh allocator returned %s, want %s", ip3, ip1)
	}
}

func TestOverlayAllocator_Exhaustion(t *testing.T) {
	// A /30 has 4 addresses: network, 2 hosts, broadcast.
	cidr := netip.MustParsePrefix("10.77.0.0/30")
	a := NewOverlayAllocator(cidr, nil, newMemAllocStore())
	ctx := context.Background()
	if _, err := a.Allocate(ctx, "agt_1"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Allocate(ctx, "agt_2"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Allocate(ctx, "agt_3"); err == nil {
		t.Fatal("expected exhaustion error")
	}
}

func TestFilePeerWriter_Atomic(t *testing.T) {
	dir := t.TempDir()
	w := &FilePeerWriter{Dir: dir}
	if err := w.Write("agt_01HZX", "base64pubkey", "10.77.0.7"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "agt_01HZX.conf"))
	if err != nil {
		t.Fatal(err)
	}
	want := "# agent agt_01HZX\n[Peer]\nPublicKey = base64pubkey\nAllowedIPs = 10.77.0.7/32\nPersistentKeepalive = 25\n"
	if string(got) != want {
		t.Errorf("peer file:\n%s\nwant:\n%s", got, want)
	}
	// No temp files left behind.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".tmp" || strings.HasPrefix(e.Name(), ".peer-") {
			t.Errorf("leftover temp file %q", e.Name())
		}
	}
}

func TestFilePeerWriter_RemoveDeletesFile(t *testing.T) {
	dir := t.TempDir()
	w := &FilePeerWriter{Dir: dir}
	if err := w.Write("agt_01HZX", "k", "10.77.0.7"); err != nil {
		t.Fatal(err)
	}
	if err := w.Remove("agt_01HZX"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "agt_01HZX.conf")); !os.IsNotExist(err) {
		t.Errorf("file still exists after Remove: %v", err)
	}
	// Removing a non-existent file is a no-op.
	if err := w.Remove("agt_nope"); err != nil {
		t.Errorf("Remove of missing file: %v", err)
	}
}
