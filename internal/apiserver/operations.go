// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"errors"
	"net/http"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// handleGetOperation serves GET /v1/operations/{id} (guide §9.3): 200
// with the operation, or 404 not_found for an unknown, malformed, or
// pruned id.
func (s *Server) handleGetOperation(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.opts.Ops == nil || !apitypes.IsOperationID(id) {
		WriteError(w, r, apierr.NewCode(apierr.NotFound, "not found"))
		return
	}
	op, err := s.opts.Ops.Get(r.Context(), id)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			WriteError(w, r, apierr.NewCode(apierr.NotFound, "not found"))
			return
		}
		WriteError(w, r, err)
		return
	}
	WriteJSON(w, http.StatusOK, op)
}

// writeInProgress writes the 409 operation_in_progress response with the
// running operation id (guide §9.3). The deployment handlers (tasks
// 23-26) and the engine use it when a second mutating request arrives for
// a deployment with an operation in flight.
func writeInProgress(w http.ResponseWriter, opID string) {
	WriteError(w, nil, apierr.NewCode(apierr.OperationInProgress, "operation in progress").
		WithDetails("operation_id", opID))
}
