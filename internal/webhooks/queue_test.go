// SPDX-License-Identifier: Apache-2.0

package webhooks

import (
	"testing"
	"time"
)

func TestQueue_NotifyCoalesces(t *testing.T) {
	q := NewQueue()
	q.Notify()
	q.Notify()
	q.Notify()
	select {
	case <-q.C():
	default:
		t.Fatal("Notify did not wake the queue")
	}
	// Coalesced: only one wake-up is buffered.
	select {
	case <-q.C():
		t.Fatal("second wake-up buffered (should coalesce)")
	default:
	}
}

func TestQueue_NotifyNeverBlocks(t *testing.T) {
	q := NewQueue()
	done := make(chan struct{})
	go func() {
		for i := 0; i < 1000; i++ {
			q.Notify()
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Notify blocked")
	}
}
