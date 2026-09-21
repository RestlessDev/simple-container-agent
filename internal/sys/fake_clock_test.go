// SPDX-License-Identifier: Apache-2.0

package sys

import (
	"testing"
	"time"
)

func TestFakeClock_TimersFireInOrder(t *testing.T) {
	start := time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC)
	c := NewFakeClock(start)
	var fired []time.Time
	ch1 := c.After(3 * time.Second)
	ch2 := c.After(1 * time.Second)
	ch3 := c.After(2 * time.Second)
	c.BlockUntil(3)
	c.Advance(3 * time.Second)
	// Read in fire order: 1s, 2s, 3s.
	for _, ch := range []<-chan time.Time{ch2, ch3, ch1} {
		fired = append(fired, <-ch)
	}
	want := []time.Time{
		start.Add(1 * time.Second),
		start.Add(2 * time.Second),
		start.Add(3 * time.Second),
	}
	for i := range want {
		if !fired[i].Equal(want[i]) {
			t.Fatalf("fired[%d] = %v, want %v", i, fired[i], want[i])
		}
	}
}

func TestFakeClock_TickerFiresRepeatedly(t *testing.T) {
	start := time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC)
	c := NewFakeClock(start)
	tk := c.NewTicker(2 * time.Second)
	defer tk.Stop()
	c.BlockUntil(1)
	var got []time.Time
	for i := 0; i < 3; i++ {
		c.Advance(2 * time.Second)
		got = append(got, <-tk.C())
	}
	want := []time.Time{
		start.Add(2 * time.Second),
		start.Add(4 * time.Second),
		start.Add(6 * time.Second),
	}
	for i := range want {
		if !got[i].Equal(want[i]) {
			t.Fatalf("tick[%d] = %v, want %v", i, got[i], want[i])
		}
	}
}

func TestFakeClock_BlockUntil(t *testing.T) {
	c := NewFakeClock(time.Now())
	done := make(chan struct{})
	go func() {
		c.BlockUntil(2)
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("BlockUntil returned before two timers were registered")
	case <-time.After(50 * time.Millisecond):
	}
	_ = c.After(time.Second)
	_ = c.After(2 * time.Second)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("BlockUntil did not return after two timers were registered")
	}
}
