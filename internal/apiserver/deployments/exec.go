// SPDX-License-Identifier: Apache-2.0

package deployments

import (
	"net/http"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// ExecFeature reports whether exec is enabled. It is true only when the
// local configuration permits exec AND the fleet feature flag is set
// (guide §11.6); the production implementation is wired by task 38.
type ExecFeature interface {
	Exec() bool
}

// exec limits and defaults (guide §11.6).
const (
	execTimeoutDefault = 30
	execTimeoutMax     = 300
	execOutputDefault  = 65536
	execOutputMax      = 1 << 20
)

// exec handles POST /v1/deployments/{id}/exec (guide §11.6): run one
// command in a service. Disabled by default: while features.exec is
// false the endpoint answers 403 forbidden with details.reason
// "feature_disabled" and the engine is never called. The command is an
// argv array; the engine receives it unchanged.
func (h *handlers) exec(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	if err := rejectUnknownQuery(r, "wait"); err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	if h.d.Features == nil || !h.d.Features.Exec() {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.Forbidden, "exec is disabled").
			WithDetails("reason", "feature_disabled"))
		return
	}
	var req apitypes.ExecRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if req.Service == "" {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest,
			"service is required").
			WithDetails("parameter", "service"))
		return
	}
	if len(req.Cmd) == 0 {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest,
			"cmd must be a non-empty array of strings").
			WithDetails("parameter", "cmd"))
		return
	}
	timeoutS := execTimeoutDefault
	if req.TimeoutS != nil {
		timeoutS = *req.TimeoutS
		if timeoutS < 1 || timeoutS > execTimeoutMax {
			apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest,
				"timeout_s must be within 1..300").
				WithDetails("parameter", "timeout_s"))
			return
		}
	}
	req.TimeoutS = &timeoutS
	maxOut := execOutputDefault
	if req.MaxOutputBytes != nil {
		maxOut = *req.MaxOutputBytes
		if maxOut < 1 || maxOut > execOutputMax {
			apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest,
				"max_output_bytes must be within 1..1048576").
				WithDetails("parameter", "max_output_bytes"))
			return
		}
	}
	req.MaxOutputBytes = &maxOut
	op, err := h.d.Lifecycle.Exec(r.Context(), id, req)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	h.waitForResult(w, r, op)
}

// waitForResult answers exec. Without ?wait=true it returns 202 +
// Operation. With ?wait=true a finished success returns 200 + the
// operation, whose result is the apitypes.ExecResult; a finished
// failure returns the operation's error; a still-running operation
// returns 202 + Operation.
func (h *handlers) waitForResult(w http.ResponseWriter, r *http.Request, op apitypes.Operation) {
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
