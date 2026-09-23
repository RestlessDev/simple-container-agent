// SPDX-License-Identifier: Apache-2.0

// Package eventsapi serves the events feed (guide §15.3):
// GET /v1/events and GET /v1/deployments/{id}/events.
package eventsapi

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/code/internal/events"
	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

const (
	maxFollowDuration   = time.Hour
	deletedPollInterval = 5 * time.Second
)

// Deps is what the events handlers need.
type Deps struct {
	Bus   *events.Bus
	State *state.Store
	Clock sys.Clock
	Log   *slog.Logger
}

// Register wires the events endpoints onto the server.
func Register(s *apiserver.Server, d Deps) {
	h := &handlers{d: d}
	s.HandleFunc("GET /v1/events", h.events, apiserver.Streaming())
	s.HandleFunc("GET /v1/deployments/{id}/events", h.deploymentEvents, apiserver.Streaming())
}

type handlers struct{ d Deps }

// events serves the global feed.
func (h *handlers) events(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, "")
}

// deploymentEvents serves the feed filtered to one deployment.
func (h *handlers) deploymentEvents(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := h.d.State.GetDeployment(r.Context(), id); err != nil {
		if errors.Is(err, state.ErrNotFound) {
			apiserver.WriteError(w, r, apierr.NewCode(apierr.NotFound, "not found"))
			return
		}
		apiserver.WriteError(w, r, err)
		return
	}
	h.serve(w, r, id)
}

func (h *handlers) serve(w http.ResponseWriter, r *http.Request, depID string) {
	since, err := parseSince(r.URL.Query().Get("since"))
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	follow := false
	if f := r.URL.Query().Get("follow"); f != "" {
		b, err := strconv.ParseBool(f)
		if err != nil {
			apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest, "follow must be true or false").WithDetails("parameter", "follow"))
			return
		}
		follow = b
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	if follow {
		h.follow(r.Context(), w, since, depID)
		return
	}
	evs, err := h.d.Bus.Since(r.Context(), since, events.RetentionCount)
	if err != nil {
		h.d.Log.Error("events: read", "err", err)
		return
	}
	for _, ev := range evs {
		if depID != "" && ev.DeploymentID != depID {
			continue
		}
		h.writeEvent(w, ev)
	}
}

// follow streams events as they are published, ending on client
// disconnect, deployment deletion, or at most one hour.
func (h *handlers) follow(ctx context.Context, w http.ResponseWriter, since int64, depID string) {
	ch, err := h.d.Bus.Subscribe(ctx, since)
	if err != nil {
		h.d.Log.Error("events: subscribe", "err", err)
		return
	}
	deadline := h.d.Clock.After(maxFollowDuration)
	// A nil channel blocks forever in select, so the deployment-deleted
	// poll only runs for the deployment-filtered endpoint.
	var pollC <-chan time.Time
	if depID != "" {
		poll := h.d.Clock.NewTicker(deletedPollInterval)
		defer poll.Stop()
		pollC = poll.C()
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-deadline:
			return
		case <-pollC:
			if _, err := h.d.State.GetDeployment(ctx, depID); err != nil {
				return // deployment deleted
			}
		case ev, ok := <-ch:
			if !ok {
				return
			}
			if depID != "" && ev.DeploymentID != depID {
				continue
			}
			h.writeEvent(w, ev)
		}
	}
}

func (h *handlers) writeEvent(w http.ResponseWriter, ev apitypes.Event) {
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	_, _ = w.Write(append(b, '\n'))
	_ = http.NewResponseController(w).Flush()
}

func parseSince(v string) (int64, error) {
	if v == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, apierr.NewCode(apierr.InvalidRequest, "since must be a non-negative integer").WithDetails("parameter", "since")
	}
	return n, nil
}
