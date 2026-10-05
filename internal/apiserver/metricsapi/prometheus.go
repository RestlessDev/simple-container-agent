// SPDX-License-Identifier: Apache-2.0

package metricsapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/metrics/prom"
)

// prometheus handles GET /v1/metrics/prometheus: the host and every
// deployment sample as Prometheus text exposition (guide §15.2).
func (h *handlers) prometheus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if err := prom.WriteAll(w, h.d.Latest(), h.d.DeploymentLatest()); err != nil {
		// Headers are already written; the error is logged only.
		h.d.Log.Error("metrics: prometheus write", "err", err)
	}
}

// stream handles GET /v1/metrics/stream: an SSE stream with one
// message per sampling tick (5 s): event: host with the host sample,
// and event: deployment per deployment sample. An optional
// ?deployment_id= filter keeps only that deployment's events. A slow
// client is closed by the hub (bounded buffer 64).
func (h *handlers) stream(w http.ResponseWriter, r *http.Request) {
	depID := r.URL.Query().Get("deployment_id")
	ch := h.d.Subscribe()
	defer h.d.Unsubscribe(ch)
	ticker := h.d.Clock.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C():
			h.writeStreamEvent(w, "host", h.d.Latest())
		case s, ok := <-ch:
			if !ok {
				return // slow client closed by the hub
			}
			if depID != "" && s.DeploymentID != depID {
				continue
			}
			h.writeStreamEvent(w, "deployment", s)
		}
	}
}

// writeStreamEvent writes one SSE message and flushes it.
func (h *handlers) writeStreamEvent(w http.ResponseWriter, event string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
	_ = http.NewResponseController(w).Flush()
}
