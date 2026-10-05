// SPDX-License-Identifier: Apache-2.0

// Package cpkit provides everything a control plane needs to be an
// agent's counterpart: setup-code issuance, the registration, heartbeat
// and config handlers, agent-request and webhook verifiers, the
// fleet-config signer, the overlay address allocator, and the peer-file
// writer (API guide §4–§5, §7, §15.3, §17.1). It is the public,
// external-CP-facing counterpart to the agent's internal packages; its
// public API never exposes internal/... types.
package cpkit

import (
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

// NonceCache is a replay cache for (key id, nonce) pairs (guide §7.4).
// A nonce is recorded only after its signature verifies, so an attacker
// cannot burn a victim's nonces by sending garbage. It is a thin public
// wrapper over the shared internal cache so external control planes can
// use it without importing internal/.
type NonceCache struct {
	inner *sign.NonceCache
}

// NewNonceCache returns a NonceCache with the given ttl and capacity.
// clk supplies the current time; pass time.Now in production.
func NewNonceCache(clk func() time.Time, ttl time.Duration, max int) *NonceCache {
	return &NonceCache{inner: sign.NewNonceCache(clockFunc(clk), ttl, max)}
}

// Seen records (keyID, nonce) and returns true if it was already present
// (atomic check-and-set). Expired entries are pruned lazily.
func (n *NonceCache) Seen(keyID, nonce string) bool {
	return n.inner.Seen(keyID, nonce)
}

// clockFunc adapts a func() time.Time to the internal sys.Clock.
type clockFunc func() time.Time

func (f clockFunc) Now() time.Time { return f() }
func (f clockFunc) After(d time.Duration) <-chan time.Time {
	return time.After(d)
}
func (f clockFunc) NewTicker(d time.Duration) sys.Ticker {
	return &funcTicker{t: time.NewTicker(d)}
}

type funcTicker struct{ t *time.Ticker }

func (f *funcTicker) C() <-chan time.Time { return f.t.C }
func (f *funcTicker) Stop()               { f.t.Stop() }
