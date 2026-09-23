// SPDX-License-Identifier: Apache-2.0

package webhooks

// Queue is the sender's in-memory wake-up channel. Events themselves
// live in the events store (durable); the queue only tells the sender
// that new events exist. Notify coalesces: a sender that is already
// awake does not accumulate wake-ups.
type Queue struct {
	ch chan struct{}
}

// NewQueue returns an empty wake-up queue.
func NewQueue() *Queue {
	return &Queue{ch: make(chan struct{}, 1)}
}

// Notify wakes the sender; it never blocks.
func (q *Queue) Notify() {
	select {
	case q.ch <- struct{}{}:
	default:
	}
}

// C is the wake-up channel.
func (q *Queue) C() <-chan struct{} {
	return q.ch
}
