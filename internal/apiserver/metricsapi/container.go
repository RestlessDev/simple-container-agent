// SPDX-License-Identifier: Apache-2.0

package metricsapi

import (
	"context"
	"net/http"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// DeploymentLatest returns the latest sample of every deployment,
// sorted by id (the collector's All).
type DeploymentLatest func() []apitypes.DeploymentSample

// DeploymentLatestOne returns the latest sample of one deployment.
type DeploymentLatestOne func(depID string) (apitypes.DeploymentSample, bool)

// DeploymentRange reads the stored history of one deployment
// (resolution 5 s or 60 s, after is the exclusive cursor, -1 for the
// first page).
type DeploymentRange func(ctx context.Context, depID string, from, to time.Time, res time.Duration, limit int, after int64) ([]apitypes.DeploymentSample, int64, error)

// DeploymentExists reports whether a deployment exists (404 check).
type DeploymentExists func(ctx context.Context, depID string) (bool, error)

// deploymentHandlers serves the per-deployment metrics endpoints
// (guide §15.2, task 33).
type deploymentHandlers struct {
	d         Deps
	latest    DeploymentLatest
	latestOne DeploymentLatestOne
	rangeFn   DeploymentRange
	exists    DeploymentExists
}

// registerDeploymentMetrics wires the deployment metrics endpoints.
func registerDeploymentMetrics(s *apiserver.Server, d Deps, h *deploymentHandlers) {
	s.HandleFunc("GET /v1/metrics/deployments", h.list)
	s.HandleFunc("GET /v1/deployments/{id}/metrics", h.get)
	s.HandleFunc("GET /v1/deployments/{id}/metrics/history", h.history)
}

// list handles GET /v1/metrics/deployments: the latest sample of every
// deployment.
func (h *deploymentHandlers) list(w http.ResponseWriter, r *http.Request) {
	apiserver.WriteJSON(w, http.StatusOK, apitypes.List[apitypes.DeploymentSample]{
		Items: h.latest(),
		Next:  nil,
	})
}

// get handles GET /v1/deployments/{id}/metrics: the latest sample of
// one deployment. Unknown deployments are 404; a known deployment with
// no sample yet (first 5 s) returns a zero sample.
func (h *deploymentHandlers) get(w http.ResponseWriter, r *http.Request) {
	depID := r.PathValue("id")
	exists, err := h.exists(r.Context(), depID)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	if !exists {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.NotFound, "deployment not found").
			WithDetails("deployment_id", depID))
		return
	}
	s, ok := h.latestOne(depID)
	if !ok {
		s = apitypes.DeploymentSample{DeploymentID: depID}
	}
	apiserver.WriteJSON(w, http.StatusOK, s)
}

// history handles GET /v1/deployments/{id}/metrics/history: stored
// samples in [from, to] at the given resolution, paginated (guide
// §9.5, §15.2).
func (h *deploymentHandlers) history(w http.ResponseWriter, r *http.Request) {
	depID := r.PathValue("id")
	exists, err := h.exists(r.Context(), depID)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	if !exists {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.NotFound, "deployment not found").
			WithDetails("deployment_id", depID))
		return
	}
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
	items, next, err := h.rangeFn(r.Context(), depID, from, to, res, maxPoints, after)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	var nextPtr *string
	if next != 0 {
		c := encodeCursor(next)
		nextPtr = &c
	}
	apiserver.WriteJSON(w, http.StatusOK, apitypes.List[apitypes.DeploymentSample]{Items: items, Next: nextPtr})
}
