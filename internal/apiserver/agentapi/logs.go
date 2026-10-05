// SPDX-License-Identifier: Apache-2.0

package agentapi

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/logs"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// agentLogID is the container id under which the agent's own log file
// is addressed (guide §10.4).
const agentLogID = "agent"

// logs handles GET /v1/agent/logs (guide §10.4): the agent's own log
// file as NDJSON (or SSE with Accept: text/event-stream and
// follow=true). Admin only. The service parameter is not supported
// here: there is exactly one stream.
func (h *handlers) logs(w http.ResponseWriter, r *http.Request) {
	q, err := logs.ParseQuery(r.URL.Query(), h.d.Clock.Now())
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	if q.Service != "" {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest,
			"service is not supported on agent logs").
			WithDetails("parameter", "service"))
		return
	}
	reader := logs.NewReader(h.d.Logs)
	lines, err := reader.Read(r.Context(), map[string]string{agentLogID: agentLogID}, q)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	sse := q.Follow && r.Header.Get("Accept") == "text/event-stream"
	if sse {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
	} else {
		w.Header().Set("Content-Type", "application/x-ndjson")
	}
	w.WriteHeader(http.StatusOK)
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	for line := range lines {
		h.writeLine(w, line, q.Timestamps, sse)
	}
}

// lineJSON is the wire shape of one log line; ts is omitted when
// timestamps=false.
type lineJSON struct {
	TS      *time.Time `json:"ts,omitempty"`
	Service string     `json:"service"`
	Stream  string     `json:"stream"`
	Line    string     `json:"line"`
}

// writeLine writes one line as NDJSON or SSE and flushes.
func (h *handlers) writeLine(w http.ResponseWriter, line apitypes.LogLine, timestamps, sse bool) {
	var ts *time.Time
	if timestamps {
		t := line.TS
		ts = &t
	}
	b, err := json.Marshal(lineJSON{TS: ts, Service: line.Service, Stream: line.Stream, Line: line.Line})
	if err != nil {
		return
	}
	if sse {
		_, _ = w.Write(append([]byte("data: "), append(b, '\n', '\n')...))
	} else {
		_, _ = w.Write(append(b, '\n'))
	}
	http.NewResponseController(w).Flush()
}
