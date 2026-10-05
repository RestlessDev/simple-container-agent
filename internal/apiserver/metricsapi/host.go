// SPDX-License-Identifier: Apache-2.0

// Package metricsapi exposes the host metrics endpoints of API guide
// §15.2 on the API server (task 32): GET /v1/metrics/host returns the
// latest sample, GET /v1/metrics/host/history returns the stored
// history with resolution/from/to/cursor parameters. Handlers depend on
// narrow interfaces (Deps) so tests use fakes; the production wiring is
// assembled by task 38.
package metricsapi

import (
	"context"
	"encoding/base64"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Deps is what the handlers need. Latest returns the collector's most
// recent sample; Range reads the stored history (resolution 5 s or
// 60 s, after is the exclusive cursor, -1 for the first page). The
// deployment fields (task 33) serve the per-deployment, Prometheus and
// stream endpoints.
type Deps struct {
	Latest func() apitypes.HostSample
	Range  func(ctx context.Context, from, to time.Time, res time.Duration, limit int, after int64) ([]apitypes.HostSample, int64, error)
	Clock  sys.Clock
	Log    *slog.Logger

	DeploymentLatest    DeploymentLatest
	DeploymentLatestOne DeploymentLatestOne
	DeploymentRange     DeploymentRange
	DeploymentExists    DeploymentExists
	Subscribe           func() chan apitypes.DeploymentSample
	Unsubscribe         func(ch chan apitypes.DeploymentSample)
}

// Register wires the metrics endpoints onto the server.
func Register(s *apiserver.Server, d Deps) {
	h := &handlers{d: d}
	s.HandleFunc("GET /v1/metrics/host", h.host)
	s.HandleFunc("GET /v1/metrics/host/history", h.history)
	s.HandleFunc("GET /v1/metrics/prometheus", h.prometheus)
	s.HandleFunc("GET /v1/metrics/stream", h.stream, apiserver.Streaming())
	dh := &deploymentHandlers{
		d:         d,
		latest:    d.DeploymentLatest,
		latestOne: d.DeploymentLatestOne,
		rangeFn:   d.DeploymentRange,
		exists:    d.DeploymentExists,
	}
	registerDeploymentMetrics(s, d, dh)
}

type handlers struct{ d Deps }

// host handles GET /v1/metrics/host: the latest sample.
func (h *handlers) host(w http.ResponseWriter, r *http.Request) {
	apiserver.WriteJSON(w, http.StatusOK, h.d.Latest())
}

// history handles GET /v1/metrics/host/history: stored samples in
// [from, to] at the given resolution, paginated (guide §9.5, §15.2).
func (h *handlers) history(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	res, err := parseResolution(q.Get("resolution"))
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	now := h.d.Clock.Now()
	from, to, err := parseRange(q.Get("from"), q.Get("to"), now)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	after, err := parseCursor(q.Get("cursor"))
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	items, next, err := h.d.Range(r.Context(), from, to, res, maxPoints, after)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	var nextPtr *string
	if next != 0 {
		c := encodeCursor(next)
		nextPtr = &c
	}
	apiserver.WriteJSON(w, http.StatusOK, apitypes.List[apitypes.HostSample]{Items: items, Next: nextPtr})
}

// maxPoints caps one history response (guide §15.2).
const maxPoints = 10000

// parseResolution maps the resolution parameter to a duration.
func parseResolution(v string) (time.Duration, error) {
	switch v {
	case "", "60s":
		return 60 * time.Second, nil
	case "5s":
		return 5 * time.Second, nil
	}
	return 0, apierr.NewCode(apierr.InvalidRequest, "resolution must be 5s or 60s").
		WithDetails("parameter", "resolution")
}

// parseRange parses from/to as RFC3339 or unix seconds; defaults are
// now-1h and now. from > to is rejected.
func parseRange(fromV, toV string, now time.Time) (time.Time, time.Time, error) {
	from, err := parseTimeParam(fromV, now.Add(-time.Hour))
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	to, err := parseTimeParam(toV, now)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	if from.After(to) {
		return time.Time{}, time.Time{}, apierr.NewCode(apierr.InvalidRequest, "from must not be after to").
			WithDetails("parameter", "from")
	}
	return from, to, nil
}

// parseTimeParam parses one time parameter: RFC3339 or unix seconds.
func parseTimeParam(v string, def time.Time) (time.Time, error) {
	if v == "" {
		return def, nil
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, nil
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		return time.Unix(n, 0).UTC(), nil
	}
	return time.Time{}, apierr.NewCode(apierr.InvalidRequest, "time must be RFC3339 or unix seconds").
		WithDetails("parameter", "from")
}

const cursorVersion = 1

// encodeCursor makes the opaque pagination cursor: base64url of a
// version byte plus the last ts_unix (guide §9.5).
func encodeCursor(ts int64) string {
	b := make([]byte, 0, 9)
	b = append(b, byte(cursorVersion))
	b = append(b, strconv.FormatInt(ts, 10)...)
	return base64.RawURLEncoding.EncodeToString(b)
}

// parseCursor decodes the cursor back into the exclusive ts_unix; an
// empty cursor means the first page (-1).
func parseCursor(v string) (int64, error) {
	if v == "" {
		return -1, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(b) < 2 || b[0] != byte(cursorVersion) {
		return 0, apierr.NewCode(apierr.InvalidRequest, "invalid cursor").
			WithDetails("parameter", "cursor")
	}
	ts, err := strconv.ParseInt(string(b[1:]), 10, 64)
	if err != nil {
		return 0, apierr.NewCode(apierr.InvalidRequest, "invalid cursor").
			WithDetails("parameter", "cursor")
	}
	return ts, nil
}
