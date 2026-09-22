// SPDX-License-Identifier: Apache-2.0

package reconcile

import (
	"testing"
	"time"
)

func TestBackoffDelay_Schedule(t *testing.T) {
	want := []time.Duration{
		1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second,
		16 * time.Second, 32 * time.Second, 64 * time.Second, 128 * time.Second,
		256 * time.Second, 300 * time.Second, 300 * time.Second,
	}
	for n, w := range want {
		if got := backoffDelay(n); got != w {
			t.Errorf("backoffDelay(%d) = %v, want %v", n, got, w)
		}
	}
}

func TestRecentRestarts_Window(t *testing.T) {
	now := time.Date(2026, 9, 20, 15, 0, 0, 0, time.UTC)
	times := []time.Time{
		now.Add(-20 * time.Minute), // outside window
		now.Add(-9 * time.Minute),  // inside
		now.Add(-1 * time.Minute),  // inside
	}
	got := recentRestarts(times, now)
	if len(got) != 2 {
		t.Fatalf("recentRestarts = %d, want 2", len(got))
	}
	if !got[0].Equal(times[1]) || !got[1].Equal(times[2]) {
		t.Fatalf("recentRestarts order wrong: %v", got)
	}
}
