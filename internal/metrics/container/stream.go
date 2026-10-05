// SPDX-License-Identifier: Apache-2.0

package container

import (
	"sync"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Hub fans one deployment sample out to every subscriber. Each
// subscriber gets a bounded buffer; a slow subscriber (buffer full) is
// closed rather than blocking the collector (guide §15.2 stream).
type Hub struct {
	mu   sync.Mutex
	subs map[chan apitypes.DeploymentSample]struct{}
	buf  int
}

// NewHub builds a hub with the given per-subscriber buffer size.
func NewHub(buf int) *Hub {
	if buf <= 0 {
		buf = 64
	}
	return &Hub{subs: make(map[chan apitypes.DeploymentSample]struct{}), buf: buf}
}

// Subscribe registers a new subscriber channel (buffered, size buf).
func (h *Hub) Subscribe() chan apitypes.DeploymentSample {
	ch := make(chan apitypes.DeploymentSample, h.buf)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

// Unsubscribe removes a subscriber and closes its channel.
func (h *Hub) Unsubscribe(ch chan apitypes.DeploymentSample) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.subs[ch]; ok {
		delete(h.subs, ch)
		close(ch)
	}
}

// Publish delivers one sample to every subscriber, dropping (closing)
// subscribers whose buffer is full.
func (h *Hub) Publish(s apitypes.DeploymentSample) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- s:
		default:
			// Slow subscriber: close it; the reader sees !ok and stops.
			delete(h.subs, ch)
			close(ch)
		}
	}
}
