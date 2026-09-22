// SPDX-License-Identifier: Apache-2.0

package deployments

import (
	"context"
	"net/http"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// RestoreHandler is implemented by task 45 (restore/migration). This
// task only defines it and routes to it; task 38 wires the real one.
type RestoreHandler interface {
	Restore(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.Operation, error)
}

// createRestore routes a restore_from create to the RestoreHandler
// (guide §16.5). A dry run of a restore is not defined and is rejected;
// compose together with restore_from is rejected; a nil handler (before
// task 45 lands) answers 503 not_ready.
func (h *handlers) createRestore(w http.ResponseWriter, r *http.Request, req apitypes.DeploymentRequest, dryRun bool) {
	if dryRun {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest,
			"dry run of a restore is not supported"))
		return
	}
	if req.Compose != "" {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest,
			"restore_from is used instead of compose; exactly one of compose/restore_from may be set").
			WithDetails("parameter", "restore_from"))
		return
	}
	if h.d.Restore == nil {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.NotReady,
			"restore is not available yet"))
		return
	}
	op, err := h.d.Restore.Restore(r.Context(), req)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	h.waitFor(w, r, op, http.StatusCreated)
}
