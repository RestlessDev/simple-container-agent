// SPDX-License-Identifier: Apache-2.0

package cpkit

import (
	"testing"
	"time"
)

func TestNonceCache_Seen(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	n := NewNonceCache(func() time.Time { return now }, 150*time.Second, 1000)
	if n.Seen("agt_1", "nonce1") {
		t.Error("first nonce should not be seen")
	}
	if !n.Seen("agt_1", "nonce1") {
		t.Error("second nonce should be seen")
	}
	// Different agent, same nonce is fine.
	if n.Seen("agt_2", "nonce1") {
		t.Error("same nonce for different agent should not be seen")
	}
}

func TestNonceCache_Expires(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	n := NewNonceCache(func() time.Time { return now }, 150*time.Second, 1000)
	n.Seen("agt_1", "nonce1")
	// Advance past the TTL.
	now = now.Add(200 * time.Second)
	if n.Seen("agt_1", "nonce1") {
		t.Error("expired nonce should not be seen")
	}
}
