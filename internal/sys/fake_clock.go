// SPDX-License-Identifier: Apache-2.0

package sys

import (
	"sync"
	"time"
)

// RealClock is the production Clock backed by the real time source.
type RealClock struct{}

// Now returns the current time.
func (RealClock) Now() time.Time { return time.Now() }

// After waits for d and then sends the current time on the returned channel.
func (RealClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// NewTicker returns a Ticker that sends the current time every d.
func (RealClock) NewTicker(d time.Duration) Ticker { return &realTicker{t: time.NewTicker(d)} }

type realTicker struct{ t *time.Ticker }

func (r *realTicker) C() <-chan time.Time { return r.t.C }
func (r *realTicker) Stop()               { r.t.Stop() }

// FakeClock is a deterministic Clock for tests. Advance fires due timers and
// tickers synchronously in timestamp order.
type FakeClock struct {
	mu     sync.Mutex
	cond   *sync.Cond
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	next   time.Time
	period time.Duration // 0 means one-shot
	ch     chan time.Time
	done   bool
}

// NewFakeClock returns a FakeClock starting at start.
func NewFakeClock(start time.Time) *FakeClock {
	c := &FakeClock{now: start}
	c.cond = sync.NewCond(&c.mu)
	return c
}

// Now returns the fake current time.
func (c *FakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// After registers a one-shot timer due in d.
func (c *FakeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{next: c.now.Add(d), ch: make(chan time.Time, 1)}
	c.timers = append(c.timers, t)
	c.cond.Broadcast()
	return t.ch
}

// NewTicker registers a repeating timer with period d.
func (c *FakeClock) NewTicker(d time.Duration) Ticker {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{next: c.now.Add(d), period: d, ch: make(chan time.Time, 1)}
	c.timers = append(c.timers, t)
	c.cond.Broadcast()
	return &fakeTicker{c: c, t: t}
}

type fakeTicker struct {
	c *FakeClock
	t *fakeTimer
}

func (f *fakeTicker) C() <-chan time.Time { return f.t.ch }
func (f *fakeTicker) Stop() {
	f.c.mu.Lock()
	defer f.c.mu.Unlock()
	f.t.done = true
}

// Advance moves the clock forward by d, firing every timer/ticker due in
// that window in timestamp order. Deliveries are synchronous; a ticker whose
// channel is full drops the tick, like time.Ticker.
func (c *FakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	target := c.now.Add(d)
	for {
		var earliest *fakeTimer
		for _, t := range c.timers {
			if t.done || t.next.After(target) {
				continue
			}
			if earliest == nil || t.next.Before(earliest.next) {
				earliest = t
			}
		}
		if earliest == nil {
			break
		}
		c.now = earliest.next
		if earliest.period == 0 {
			earliest.done = true
		} else {
			earliest.next = earliest.next.Add(earliest.period)
		}
		select {
		case earliest.ch <- c.now:
		default:
		}
	}
	c.now = target
	c.cond.Broadcast()
}

// BlockUntil blocks until at least n timers/tickers are registered.
func (c *FakeClock) BlockUntil(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.timers) < n {
		c.cond.Wait()
	}
}
