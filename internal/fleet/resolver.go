// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"context"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

// Host resolution policy (guide §17.1): direct-mode {host} entries are
// resolved every 60 s; when resolution fails, the last-known addresses
// are kept for up to 24 h.
const (
	hostResolveInterval = 60 * time.Second
	hostLastKnownTTL    = 24 * time.Hour
)

// hostEntry is the cached resolution of one host.
type hostEntry struct {
	addrs   []netip.Addr
	lastOK  time.Time // last successful resolution
	lastTry time.Time // last attempt
}

// hostResolver resolves direct-mode {host} entries with the 60 s /
// 24 h policy.
type hostResolver struct {
	resolver Resolver
	clk      sys.Clock
	log      *slog.Logger
	mu       sync.Mutex
	cache    map[string]hostEntry
}

func newHostResolver(r Resolver, clk sys.Clock, log *slog.Logger) *hostResolver {
	return &hostResolver{resolver: r, clk: clk, log: log, cache: make(map[string]hostEntry)}
}

// resolve returns the current addresses of host. A result younger than
// 60 s is returned as-is; otherwise the host is re-resolved)Skip. When
// resolution fails, the last-known addresses are kept for up to 24 h.
func (h *hostResolver) resolve(ctx context.Context, host string) []netip.Addr {
	now := h.clk.Now()
	h.mu.Lock()
	e, ok := h.cache[host]
	if ok && now.Sub(e.lastTry) < hostResolveInterval {
		h.mu.Unlock()
		return e.addrs
	}
	h.mu.Unlock()

	addrs, err := h.resolver.LookupHost(ctx, host)
	h.mu.Lock()
	defer h.mu.Unlock()
	if err == nil {
		parsed := make([]netip.Addr, 0, len(addrs))
		for _, a := range addrs {
			if ip, err := netip.ParseAddr(a); err == nil {
				parsed = append(parsed, ip)
			}
		}
		h.cache[host] = hostEntry{addrs: parsed, lastOK: now, lastTry: now}
		return parsed
	}
	h.log.Warn("fleet: resolve host", "host", host, "err", err)
	if ok && now.Sub(e.lastOK) < hostLastKnownTTL {
		e.lastTry = now
		h.cache[host] = e
		return e.addrs
	}
	delete(h.cache, host)
	return nil
}
