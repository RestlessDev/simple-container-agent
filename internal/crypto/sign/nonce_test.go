// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

func TestNonceCache_ExpiresAfterTTL(t *testing.T) {
	start := time.Unix(guideTimestamp, 0)
	clk := sys.NewFakeClock(start)
	c := NewNonceCache(clk, 150*time.Second, 1000)

	if c.Seen("k1", "nonce-1") {
		t.Fatal("first Seen returned true")
	}
	if !c.Seen("k1", "nonce-1") {
		t.Fatal("second Seen returned false")
	}
	// A different nonce is fine.
	if c.Seen("k1", "nonce-2") {
		t.Fatal("different nonce reported as seen")
	}
	// After the TTL the first nonce is forgotten.
	clk.Advance(151 * time.Second)
	if c.Seen("k1", "nonce-1") {
		t.Fatal("expired nonce still reported as seen")
	}
}

func TestNonceCache_BoundedSize(t *testing.T) {
	clk := sys.NewFakeClock(time.Unix(guideTimestamp, 0))
	c := NewNonceCache(clk, 150*time.Second, 100)
	for i := 0; i < 200; i++ {
		c.Seen("k1", nonceN(i))
	}
	if len(c.order) > 100 {
		t.Fatalf("cache size = %d, want <= 100", len(c.order))
	}
	// The oldest entries were evicted first.
	if c.Seen("k1", nonceN(0)) {
		t.Error("oldest entry still present after eviction")
	}
	// The newest entry is still present (it was just inserted).
	if !c.Seen("k1", nonceN(199)) {
		t.Error("newest entry missing after eviction")
	}
}

func TestNonceCache_Concurrent(t *testing.T) {
	clk := sys.NewFakeClock(time.Unix(guideTimestamp, 0))
	c := NewNonceCache(clk, 150*time.Second, 1000)
	var wg sync.WaitGroup
	var first int32
	var mu sync.Mutex
	firstCount := 0
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !c.Seen("k1", "same-nonce") {
				mu.Lock()
				firstCount++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if firstCount != 1 {
		t.Errorf("Seen returned false %d times, want exactly 1", firstCount)
	}
	_ = first
}

func nonceN(i int) string {
	return fmt.Sprintf("nonce-%08d", i)
}
