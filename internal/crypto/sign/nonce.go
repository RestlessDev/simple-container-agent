// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"sync"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

// NonceCache remembers (key id, nonce) pairs for ttl and rejects repeats
// (guide §7.4). A nonce is recorded only after its signature verifies, so
// an attacker cannot burn a victim's nonces by sending garbage.
type NonceCache struct {
	clk sys.Clock
	ttl time.Duration
	max int

	mu    sync.Mutex
	seen  map[string]time.Time // key -> expiry
	order []string             // FIFO of keys, insertion order == expiry order
}

// NewNonceCache returns a NonceCache with the given ttl and capacity.
func NewNonceCache(clk sys.Clock, ttl time.Duration, max int) *NonceCache {
	return &NonceCache{
		clk:  clk,
		ttl:  ttl,
		max:  max,
		seen: make(map[string]time.Time),
	}
}

// Seen records (keyID, nonce) and returns true if it was already present
// (atomic check-and-set). Expired entries are pruned lazily from the front
// of the FIFO on each call.
func (n *NonceCache) Seen(keyID, nonce string) bool {
	key := keyID + "\x00" + nonce
	now := n.clk.Now()
	n.mu.Lock()
	defer n.mu.Unlock()

	for len(n.order) > 0 {
		oldest := n.order[0]
		if n.seen[oldest].After(now) {
			break
		}
		delete(n.seen, oldest)
		n.order = n.order[1:]
	}

	if _, ok := n.seen[key]; ok {
		return true
	}
	n.seen[key] = now.Add(n.ttl)
	n.order = append(n.order, key)
	if len(n.order) > n.max {
		evict := n.order[0]
		n.order = n.order[1:]
		delete(n.seen, evict)
	}
	return false
}
