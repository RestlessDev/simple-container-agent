// SPDX-License-Identifier: Apache-2.0

package events

import (
	"context"
	"sync"

	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// subBuffer is the per-subscriber buffer; a subscriber that cannot keep
// up is dropped with a final overflow event (guide §15.3).
const subBuffer = 256

// Bus is the publish/subscribe event bus.
type Bus struct {
	store *Store
	clk   sys.Clock

	mu     sync.Mutex
	subs   map[int64]*subscriber
	nextID int64
	closed bool
}

type subscriber struct {
	ch chan apitypes.Event
}

// NewBus builds a bus over the given state store.
func NewBus(st *state.Store, clk sys.Clock) *Bus {
	return &Bus{
		store: NewStore(st, clk),
		clk:   clk,
		subs:  make(map[int64]*subscriber),
	}
}

// Publish persists the event and fans it out to every subscriber. It
// never blocks: a slow subscriber is dropped with a final overflow
// event. After Close it is a safe no-op.
func (b *Bus) Publish(e Event) {
	if e.Time.IsZero() {
		e.Time = b.clk.Now()
	}
	seq, err := b.store.Append(context.Background(), e)
	if err != nil {
		return
	}
	ev := apitypes.Event{
		Seq:          seq,
		Type:         e.Type,
		Time:         e.Time,
		DeploymentID: e.DeploymentID,
		Service:      e.Service,
		Data:         e.Data,
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	for id, s := range b.subs {
		select {
		case s.ch <- ev:
		default:
			// Too slow: drop with a final overflow event. Drain the
			// buffer first so the overflow is actually delivered.
			for {
				select {
				case <-s.ch:
				default:
					goto drained
				}
			}
		drained:
			s.ch <- apitypes.Event{Type: apitypes.EventOverflow}
			close(s.ch)
			delete(b.subs, id)
		}
	}
}

// Subscribe returns a channel of events with seq > since: the persisted
// backlog first, then live events, with no gap and no duplicate. The
// channel closes when the bus is closed, the subscriber is dropped, or
// ctx is cancelled.
func (b *Bus) Subscribe(ctx context.Context, since int64) (<-chan apitypes.Event, error) {
	ch := make(chan apitypes.Event, subBuffer)
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		close(ch)
		return ch, nil
	}
	id := b.nextID
	b.nextID++
	b.subs[id] = &subscriber{ch: ch}
	b.mu.Unlock()

	// Read the persisted backlog after registering, so events published
	// in between land in the buffer and are drained below.
	backlog, err := b.store.Since(ctx, since, RetentionCount)
	if err != nil {
		b.remove(id)
		return nil, err
	}

	out := make(chan apitypes.Event)
	go func() {
		defer close(out)
		defer b.remove(id)
		// Deliver the persisted backlog first (no gap, no duplicate:
		// live events with seq <= lastBacklog came from the race window).
		last := since
		for _, e := range backlog {
			if e.Seq <= since {
				continue
			}
			select {
			case out <- e:
			case <-ctx.Done():
				return
			}
			last = e.Seq
		}
		// Then live events.
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-ch:
				if !ok {
					return // dropped or bus closed
				}
				if ev.Seq != 0 && ev.Seq <= last {
					continue // duplicate from the race window
				}
				last = ev.Seq
				select {
				case out <- ev:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, nil
}

// Since returns up to limit persisted events with seq > after, oldest
// first (the non-follow read path of the events endpoint).
func (b *Bus) Since(ctx context.Context, after int64, limit int) ([]apitypes.Event, error) {
	return b.store.Since(ctx, after, limit)
}

// Close drops every subscriber and makes Publish a no-op.
func (b *Bus) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	for id, s := range b.subs {
		close(s.ch)
		delete(b.subs, id)
	}
}

func (b *Bus) remove(id int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s, ok := b.subs[id]; ok {
		close(s.ch)
		delete(b.subs, id)
	}
}
