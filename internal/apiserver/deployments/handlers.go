// SPDX-License-Identifier: Apache-2.0

package deployments

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/engine"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Deps carries the narrow interfaces the handlers need. Tests inject
// fakes; task 38 wires the production implementations.
type Deps struct {
	Engine    EngineAPI
	Lifecycle LifecycleEngine
	State     StateReader
	Ops       OpsAPI
	Restore   RestoreHandler
	Hostnames HostnameIndex
	Features  ExecFeature
	Clock     sys.Clock
	Log       *slog.Logger
}

// EngineAPI is the engine surface the deployment endpoints use.
type EngineAPI interface {
	Create(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.Operation, error)
	DryRun(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.DryRunResult, error)
	Update(ctx context.Context, id string, req apitypes.DeploymentRequest, o engine.UpdateOptions) (apitypes.Operation, error)
	Patch(ctx context.Context, id string, p apitypes.DeploymentPatch) (apitypes.Operation, error)
	UpdateHostnames(ctx context.Context, id string, h apitypes.HostnamesRequest) (apitypes.Operation, error)
	Redeploy(ctx context.Context, id, service string, pull bool) (apitypes.Operation, error)
}

// StateReader serves the agent's last observed state (guide §11.3).
// Get refreshes from Podman when refresh is true; List never does.
type StateReader interface {
	List(ctx context.Context, f ListFilter) ([]apitypes.DeploymentSummary, string, error)
	Get(ctx context.Context, id string, refresh bool) (apitypes.Deployment, error)
}

// OpsAPI is the operation surface used by ?wait=true.
type OpsAPI interface {
	Wait(ctx context.Context, id string, max time.Duration) (apitypes.Operation, bool, error)
	Get(ctx context.Context, id string) (apitypes.Operation, error)
}

// HostnameIndex is the full hostname table (guide §11.3).
type HostnameIndex interface {
	All(ctx context.Context) ([]apitypes.HostnameRow, error)
}

// ListFilter is the parsed GET /deployments query.
type ListFilter struct {
	State    string
	Labels   map[string]string // all must match
	Hostname string
	Limit    int
	Cursor   string // opaque; decoded to the last deployment_id
}

type handlers struct {
	d Deps
}

// create handles POST /v1/deployments (guide §11.1): dry run, restore
// routing)Skip, or a create operation with ?wait=true support.
func (h *handlers) create(w http.ResponseWriter, r *http.Request) {
	var req apitypes.DeploymentRequest
	if !decodeBody(w, r, &req) {
		return
	}
	dryRun, err := boolQuery(r, "dry_run")
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	if req.RestoreFrom != nil {
		h.createRestore(w, r, req, dryRun)
		return
	}
	if dryRun {
		res, err := h.d.Engine.DryRun(r.Context(), req)
		if err != nil {
			apiserver.WriteError(w, r, err)
			return
		}
		apiserver.WriteJSON(w, http.StatusOK, res)
		return
	}
	op, err := h.d.Engine.Create(r.Context(), req)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	h.waitFor(w, r, op, http.StatusCreated)
}

// composeValidate handles POST /v1/compose/validate: the same dry run
// as create, never any side effect.
func (h *handlers) composeValidate(w http.ResponseWriter, r *http.Request) {
	var req apitypes.ComposeValidateRequest
	if !decodeBody(w, r, &req) {
		return
	}
	res, err := h.d.Engine.DryRun(r.Context(), apitypes.DeploymentRequest{
		Compose:      req.Compose,
		Env:          req.Env,
		DeploymentID: "validate", // project name for parsing; no side effects in a dry run
	})
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	apiserver.WriteJSON(w, http.StatusOK, res)
}

// get handles GET /v1/deployments/{id}: the full deployment, refreshed
// from Podman.
func (h *handlers) get(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	dep, err := h.d.State.Get(r.Context(), id, true)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	apiserver.WriteJSON(w, http.StatusOK, dep)
}

// list handles GET /v1/deployments with state/label/hostname filters
// and limit/cursor pagination (guide §9.5, §11.3).
func (h *handlers) list(w http.ResponseWriter, r *http.Request) {
	f, err := parseListFilter(r)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	items, next, err := h.d.State.List(r.Context(), f)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	var nextPtr *string
	if next != "" {
		nextPtr = &next
	}
	apiserver.WriteJSON(w, http.StatusOK, apitypes.List[apitypes.DeploymentSummary]{Items: items, Next: nextPtr})
}

// put handles PUT /v1/deployments/{id}: full replace (guide §11.5).
func (h *handlers) put(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	var req apitypes.DeploymentRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if req.DeploymentID != "" && req.DeploymentID != id {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.IDMismatch,
			"deployment_id does not match the path").
			WithDetails("parameter", "deployment_id"))
		return
	}
	prune, err := boolQuery(r, "prune_volumes")
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	op, err := h.d.Engine.Update(r.Context(), id, req, engine.UpdateOptions{PruneVolumes: prune})
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	h.waitFor(w, r, op, http.StatusOK)
}

// patch handles PATCH /v1/deployments/{id}: a JSON Merge Patch over the
// stored spec (guide §11.5). Only application/merge-patch+json and
// application/json are accepted.
func (h *handlers) patch(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	ct := r.Header.Get("Content-Type")
	if ct != "application/merge-patch+json" && ct != "application/json" {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest,
			"Content-Type must be application/merge-patch+json or application/json").
			WithDetails("parameter", "Content-Type"))
		return
	}
	var p apitypes.DeploymentPatch
	if !decodeBody(w, r, &p) {
		return
	}
	op, err := h.d.Engine.Patch(r.Context(), id, p)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	h.waitFor(w, r, op, http.StatusOK)
}

// putHostnames handles PUT /v1/deployments/{id}/hostnames: metadata
// only, no restart, no firewall change (guide §13.2).
func (h *handlers) putHostnames(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	var req apitypes.HostnamesRequest
	if !decodeBody(w, r, &req) {
		return
	}
	op, err := h.d.Engine.UpdateHostnames(r.Context(), id, req)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	h.waitFor(w, r, op, http.StatusOK)
}

// redeploy handles POST /v1/deployments/{id}/redeploy: re-pull and
// recreate digest-changed containers (guide §11.5). An empty body
// defaults to {"pull":true}.
func (h *handlers) redeploy(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	var req apitypes.RedeployRequest
	if !decodeBodyAllowEmpty(w, r, &req) {
		return
	}
	pull := true
	if req.Pull != nil {
		pull = *req.Pull
	}
	op, err := h.d.Engine.Redeploy(r.Context(), id, r.URL.Query().Get("service"), pull)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	h.waitFor(w, r, op, http.StatusOK)
}

// waitFor answers a mutating request. Without ?wait=true it returns
// 202 + Operation with a Location header. With ?wait=true it waits up
// to the 120 s cap: a finished success returns the deployment with
// doneStatus, a finished failure returns the operation's error as the
// HTTP error, and a still-running operation returns 202 + Operation.
// Cancelling the wait never cancels the operation.
func (h *handlers) waitFor(w http.ResponseWriter, r *http.Request, op apitypes.Operation, doneStatus int) {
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
	dep, err := h.d.State.Get(r.Context(), final.DeploymentID, true)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	apiserver.WriteJSON(w, doneStatus, dep)
}

// writeOperation answers 202 with the operation and its Location.
func writeOperation(w http.ResponseWriter, r *http.Request, op apitypes.Operation) {
	w.Header().Set("Location", "/v1/operations/"+op.ID)
	apiserver.WriteJSON(w, http.StatusAccepted, op)
}

// errorFromDetail rebuilds an API error from a finished operation's
// error detail, so ?wait=true surfaces the same body as the operation.
func errorFromDetail(ed *apitypes.ErrorDetail) error {
	if ed == nil {
		return apierr.NewCode(apierr.Internal, "operation failed")
	}
	ae := apierr.NewCode(apierr.Code(ed.Code), ed.Message)
	for k, v := range ed.Details {
		ae = ae.WithDetails(k, v)
	}
	return ae
}
