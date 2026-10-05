// SPDX-License-Identifier: Apache-2.0

package cpkit

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// AddressAllocator hands out overlay tunnel addresses (guide §4.2).
type AddressAllocator interface {
	Allocate(ctx context.Context, agentID string) (netip.Addr, error)
	Release(ctx context.Context, agentID string) error
}

// NewOverlayAllocator returns an allocator over cidr that counts up from
// the first host address, skipping the network/broadcast addresses and
// everything in reserved. Allocations are persisted through store; an
// agent that already has an address gets the same one back.
func NewOverlayAllocator(cidr netip.Prefix, reserved []netip.Addr, store AllocStore) AddressAllocator {
	res := make(map[netip.Addr]bool, len(reserved))
	for _, a := range reserved {
		res[a] = true
	}
	return &overlayAllocator{cidr: cidr, reserved: res, store: store}
}

type overlayAllocator struct {
	cidr     netip.Prefix
	reserved map[netip.Addr]bool
	store    AllocStore
}

// Allocate implements AddressAllocator.
func (o *overlayAllocator) Allocate(ctx context.Context, agentID string) (netip.Addr, error) {
	if existing, ok, err := o.store.Get(ctx, agentID); err != nil {
		return netip.Addr{}, err
	} else if ok {
		return netip.ParseAddr(existing)
	}

	allocated, err := o.store.All(ctx)
	if err != nil {
		return netip.Addr{}, err
	}
	taken := make(map[netip.Addr]bool, len(allocated)+len(o.reserved))
	for _, a := range allocated {
		addr, err := netip.ParseAddr(a)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("cpkit: stored address %q: %w", a, err)
		}
		taken[addr] = true
	}
	for a := range o.reserved {
		taken[a] = true
	}

	addr, err := o.firstFree(taken)
	if err != nil {
		return netip.Addr{}, err
	}
	if err := o.store.Set(ctx, agentID, addr.String()); err != nil {
		return netip.Addr{}, err
	}
	return addr, nil
}

// firstFree returns the lowest host address in the prefix not in taken.
func (o *overlayAllocator) firstFree(taken map[netip.Addr]bool) (netip.Addr, error) {
	// The first usable host is the network address + 1; the last usable
	// host is the broadcast address - 1.
	first := o.cidr.Masked().Addr().Next()
	last := broadcastAddr(o.cidr).Prev()
	cur := first
	for {
		if cur.Compare(last) > 0 {
			break
		}
		if !taken[cur] {
			return cur, nil
		}
		cur = cur.Next()
	}
	return netip.Addr{}, errors.New("cpkit: overlay address space exhausted")
}

// broadcastAddr returns the broadcast (last) address of a prefix.
func broadcastAddr(p netip.Prefix) netip.Addr {
	if p.Addr().Is4() {
		base := p.Masked().Addr().As4()
		hostBits := 32 - p.Bits()
		for i := 0; i < hostBits; i++ {
			base[3-i/8] |= 1 << (i % 8)
		}
		return netip.AddrFrom4(base)
	}
	base := p.Masked().Addr().As16()
	hostBits := 128 - p.Bits()
	for i := 0; i < hostBits; i++ {
		base[15-i/8] |= 1 << (i % 8)
	}
	return netip.AddrFrom16(base)
}

// Release implements AddressAllocator.
func (o *overlayAllocator) Release(ctx context.Context, agentID string) error {
	return o.store.Release(ctx, agentID)
}

// PeerWriter writes one WireGuard peer file per agent (guide §4.3).
type PeerWriter interface {
	Write(agentID, wgPublicKey, tunnelIP string) error
	Remove(agentID string) error
}

// FilePeerWriter writes <dir>/<agentID>.conf atomically (temp + rename).
type FilePeerWriter struct {
	Dir string
}

// Write implements PeerWriter.
func (w *FilePeerWriter) Write(agentID, wgPublicKey, tunnelIP string) error {
	if err := os.MkdirAll(w.Dir, 0o700); err != nil {
		return err
	}
	content := fmt.Sprintf("# agent %s\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\nPersistentKeepalive = 25\n",
		agentID, wgPublicKey, tunnelIP)
	tmp, err := os.CreateTemp(w.Dir, ".peer-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, filepath.Join(w.Dir, agentID+".conf"))
}

// Remove implements PeerWriter.
func (w *FilePeerWriter) Remove(agentID string) error {
	err := os.Remove(filepath.Join(w.Dir, agentID+".conf"))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// SortedPeerFiles returns the *.conf filenames in <dir> sorted, ignoring
// dotfiles and non-.conf files.
func SortedPeerFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var names []string
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".conf") {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}
