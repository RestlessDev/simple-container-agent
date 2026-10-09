// SPDX-License-Identifier: Apache-2.0

// Package logsapi exposes the container logs endpoint of API guide
// §15.1 on the API server (task 34): GET /v1/deployments/{id}/logs
// returns NDJSON (or SSE with Accept: text/event-stream and
// follow=true). The handler depends on narrow interfaces (Deps) so
// tests use fakes; the production wiring is assembled by task 38.
package logsapi

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/logs"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// maxFollowDuration caps a follow stream; the client reconnects with
// since=<last ts> (guide §15.1).
const maxFollowDuration = time.Hour

// deletedPollInterval is how often a follow checks the deployment still
// exists.
const deletedPollInterval = 5 * time.Second

// LogSource is the narrow podman surface the handler needs.
type LogSource interface {
	Logs(ctx context.Context, id string, o podman.LogOptions) (<-chan podman.LogLine, error)
}

// Deps is what the handler needs.
type Deps struct {
	Podman LogSource
	State  *state.Store
	Clock  sys.Clock
	Log    *slog.Logger
}

// Register wires the logs endpoint onto the server.
func Register(s *apiserver.Server, d Deps) {
	h := &handlers{d: d}
	s.HandleFunc("GET /v1/deployments/{id}/logs", h.logs, apiserver.Streaming())
}

type handlers struct{ d Deps }

// lineJSON is the wire shape of one log line; ts is omitted when
// timestamps=false.
type lineJSON struct {
	TS      *time.Time `json:"ts,omitempty"`
	Service string     `json:"service"`
	Stream  string     `json:"stream"`
	Line    string     `json:"line"`
}

// logs handles GET /v1/deployments/{id}/logs.
func (h *handlers) logs(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	if _, err := h.d.State.GetDeployment(r.Context(), id); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			err = apierr.NewCode(apierr.NotFound, "deployment not found").WithDetails("deployment_id", id)
		}
		apiserver.WriteError(w, r, err)
		return
	}
	q, err := logs.ParseQuery(r.URL.Query(), h.d.Clock.Now())
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	containers, err := h.containers(r.Context(), id, q.Service)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	if len(containers) == 0 {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.NotFound, "no such service").
			WithDetails("deployment_id", id))
		return
	}
	reader := logs.NewReader(h.d.Podman)
	lines, err := reader.Read(r.Context(), containers, q)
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
	if q.Follow {
		h.follow(r.Context(), w, lines, id, sse)
		return
	}
	for line := range lines {
		h.writeLine(w, line, q.Timestamps, sse)
	}
}

// containers resolves the deployment's services to container ids,
// filtered to one service when q.Service is set.
func (h *handlers) containers(ctx context.Context, id, service string) (map[string]string, error) {
	svcs, err := h.d.State.ListServices(ctx, id)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	for _, s := range svcs {
		if service != "" && s.Name != service {
			continue
		}
		if s.ContainerID != "" {
			out[s.Name] = s.ContainerID
		}
	}
	return out, nil
}

// follow streams until the client disconnects, the deployment is
// deleted, or maxFollowDuration elapses.
func (h *handlers) follow(ctx context.Context, w http.ResponseWriter, lines <-chan apitypes.LogLine, id string, sse bool) {
	deadline := h.d.Clock.After(maxFollowDuration)
	poll := h.d.Clock.NewTicker(deletedPollInterval)
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-deadline:
			return
		case <-poll.C():
			if _, err := h.d.State.GetDeployment(ctx, id); err != nil {
				return // deployment deleted
			}
		case line, ok := <-lines:
			if !ok {
				return
			}
			h.writeLine(w, line, true, sse)
		}
	}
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

// pathID extracts the {id} path segment.
func pathID(r *http.Request) (string, error) {
	id := r.PathValue("id")
	if id == "" {
		return "", apierr.NewCode(apierr.InvalidRequest, "missing deployment id")
	}
	return id, nil
}
