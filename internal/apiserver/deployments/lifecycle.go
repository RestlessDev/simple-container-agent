// SPDX-License-Identifier: Apache-2.0

package deployments

import (
	"context"
	"net/http"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/engine"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// LifecycleEngine is the engine surface for lifecycle and exec (guide
// §11.4, §11.6). The real engine implements it; tests use fakes.
type LifecycleEngine interface {
	Start(ctx context.Context, id, service string) (apitypes.Operation, error)
	Stop(ctx context.Context, id, service string, timeoutS int) (apitypes.Operation, error)
	Restart(ctx context.Context, id, service string) (apitypes.Operation, error)
	Delete(ctx context.Context, id string, o engine.DeleteOptions) (apitypes.Operation, error)
	Exec(ctx context.Context, id string, req apitypes.ExecRequest) (apitypes.Operation, error)
}

// stopTimeoutMax is the guide §11.4 cap on timeout_s.
const stopTimeoutMax = 300

// RegisterLifecycle wires the lifecycle and exec endpoints (guide
// §11.4, §11.6) onto the server.
func RegisterLifecycle(s *apiserver.Server, d Deps) {
	h := &handlers{d: d}
	s.HandleFunc("POST /v1/deployments/{id}/start", h.start)
	s.HandleFunc("POST /v1/deployments/{id}/stop", h.stop)
	s.HandleFunc("POST /v1/deployments/{id}/restart", h.restart)
	s.HandleFunc("DELETE /v1/deployments/{id}", h.delete)
	s.HandleFunc("POST /v1/deployments/{id}/exec", h.exec)
}

// start handles POST /v1/deployments/{id}/start (guide §11.4): start a
// stopped deployment, or one service with ?service=. The body is
// optional and defines no fields: an empty body is valid, any non-empty
// body is invalid_body.
func (h *handlers) start(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	if err := rejectUnknownQuery(r, "service", "wait"); err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	var body struct{}
	if !decodeBodyAllowEmpty(w, r, &body) {
		return
	}
	op, err := h.d.Lifecycle.Start(r.Context(), id, r.URL.Query().Get("service"))
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	h.waitFor(w, r, op, http.StatusOK)
}

// stop handles POST /v1/deployments/{id}/stop (guide §11.4): graceful
// stop, in reverse dependency order. The optional body is
// {"timeout_s": 30} (max 300); an empty body means the compose
// stop_grace_period (or 10 s).
func (h *handlers) stop(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	if err := rejectUnknownQuery(r, "service", "wait"); err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	var req apitypes.StopRequest
	if !decodeBodyAllowEmpty(w, r, &req) {
		return
	}
	timeoutS := 0
	if req.TimeoutS != nil {
		timeoutS = *req.TimeoutS
		if timeoutS < 1 || timeoutS > stopTimeoutMax {
			apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest,
				"timeout_s must be within 1..300").
				WithDetails("parameter", "timeout_s"))
			return
		}
	}
	op, err := h.d.Lifecycle.Stop(r.Context(), id, r.URL.Query().Get("service"), timeoutS)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	h.waitFor(w, r, op, http.StatusOK)
}

// restart handles POST /v1/deployments/{id}/restart (guide §11.4):
// stop then start. The body is optional and defines no fields.
func (h *handlers) restart(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	if err := rejectUnknownQuery(r, "service", "wait"); err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	var body struct{}
	if !decodeBodyAllowEmpty(w, r, &body) {
		return
	}
	op, err := h.d.Lifecycle.Restart(r.Context(), id, r.URL.Query().Get("service"))
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	h.waitFor(w, r, op, http.StatusOK)
}

// delete handles DELETE /v1/deployments/{id} (guide §11.4): remove
// every trace. ?purge_volumes defaults to true; with false the volumes
// (and their quota) are kept and reported under result.kept.volumes. A
// second delete is 404. Unknown query parameters are rejected, not
// ignored.
func (h *handlers) delete(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	if err := rejectUnknownQuery(r, "purge_volumes", "wait"); err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	purge, err := boolQuery(r, "purge_volumes")
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	opts := engine.DefaultDeleteOptions()
	if r.URL.Query().Get("purge_volumes") != "" {
		opts.PurgeVolumes = purge
	}
	op, err := h.d.Lifecycle.Delete(r.Context(), id, opts)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	h.waitForDelete(w, r, op)
}

// waitForDelete answers DELETE. Without ?wait=true it returns 202 +
// Operation. With ?wait=true it waits up to the 120 s cap: a finished
// success returns 200 + the operation (whose result carries
// freed_bytes and removed), a finished failure returns the operation's
// error, and a still-running operation returns 202 + Operation. The
// deployment is gone, so the operation itself is the response.
func (h *handlers) waitForDelete(w http.ResponseWriter, r *http.Request, op apitypes.Operation) {
	wait, err := boolQuery(r, "wait")
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	if !wait {
		writeOperation(w, r, op)
		return
	}
	final, done, err := h.d.Ops.Wait(r.Context(), op.ID, apitypes.WaitMax)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	if !done {
		writeOperation(w, r, op)
		return
	}
	if final.State == apitypes.OpFailed {
		apiserver.WriteError(w, r, errorFromDetail(final.Error))
		return
	}
	apiserver.WriteJSON(w, http.StatusOK, final)
}

// rejectUnknownQuery rejects query parameters outside the documented
// set with 400 invalid_request (details.parameter), consistent with
// strict bodies (guide §9.1).
func rejectUnknownQuery(r *http.Request, allowed ...string) error {
	for k := range r.URL.Query() {
		known := false
		for _, a := range allowed {
			if k == a {
				known = true
				break
			}
		}
		if !known {
			return apierr.NewCode(apierr.InvalidRequest, "unknown parameter").
				WithDetails("parameter", k)
		}
	}
	return nil
}
