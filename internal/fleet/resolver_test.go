// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestResolver_ResolvesEvery60s(t *testing.T) {
	env := newTestEnv(t)
	env.resolver.results["db.example.com"] = []string{"198.51.100.10"}
	r := newHostResolver(env.resolver, env.clk, testLogger())
	ctx := context.Background()
	got := r.resolve(ctx, "db.example.com")
	if len(got) != 1 || got[0] != netip.MustParseAddr("198.51.100.10") {
		t.Fatalf("resolve = %v", got)
	}
	// Within 60 s the cached result is returned without re-resolving.
	env.resolver.results["db.example.com"] = []string{"198.51.100.99"}
	env.clk.Advance(30 * time.Second)
	got = r.resolve(ctx, "db.example.com")
	if got[0] != netip.MustParseAddr("198.51.100.10") {
		t.Fatalf("cached resolve = %v, want the first result", got)
	}
	// After 60 s the host is re-resolved.
	env.clk.Advance(31 * time.Second)
	got = r.resolve(ctx, "db.example.com")
	if got[0] != netip.MustParseAddr("198.51.100.99") {
		t.Fatalf("re-resolved = %v, want the new result", got)
	}
}

func TestResolver_LastKnownKept24h(t *testing.T) {
	env := newTestEnv(t)
	env.resolver.results["db.example.com"] = []string{"198.51.100.10"}
	r := newHostResolver(env.resolver, env.clk, testLogger())
	ctx := context.Background()
	r.resolve(ctx, "db.example.com")
	// Resolution now fails: the last-known address is kept.
	env.resolver.err = errors.New("dns: no such host")
	env.clk.Advance(hostResolveInterval + time.Second)
	got := r.resolve(ctx, "db.example.com")
	if len(got) != 1 || got[0] != netip.MustParseAddr("198.51.100.10") {
		t.Fatalf("last-known = %v, want the cached address", got)
	}
	// After 24 h of failures the entry is dropped.
	env.clk.Advance(hostLastKnownTTL + time.Second)
	got = r.resolve(ctx, "db.example.com")
	if len(got) != 0 {
		t.Fatalf("resolve after 24 h = %v, want none", got)
	}
}

func TestResolver_IgnoresUnparseableResults(t *testing.T) {
	env := newTestEnv(t)
	env.resolver.results["bad.example.com"] = []string{"not-an-ip"}
	r := newHostResolver(env.resolver, env.clk, testLogger())
	if got := r.resolve(context.Background(), "bad.example.com"); len(got) != 0 {
		t.Fatalf("resolve = %v, want none", got)
	}
}
