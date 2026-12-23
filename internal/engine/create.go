// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/capacity"
	"github.com/RestlessDev/simple-container-agent/internal/compose"
	"github.com/RestlessDev/simple-container-agent/internal/compose/translate"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/ports"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Step names, owned by the engine and never reused with a different
// meaning (guide §9.3: "step names are informative and may grow").
const (
	stepValidate       = "validate"
	stepAdmit          = "admit"
	stepPersist        = "persist"
	stepResolveImages  = "resolve_images"
	stepSecrets        = "secrets"
	stepNetworks       = "networks"
	stepEnsureNetworks = "ensure_networks"
	stepVolumes        = "volumes"
	stepQuota          = "quota"
	stepContainers     = "containers"
	stepFirewall       = "firewall"
	stepStart          = "start"
	stepHooks          = "hooks"
	stepFinalize       = "finalize"
)

// createSteps is the full create pipeline, pre-registered as pending by
// ops.Start.
var createSteps = []string{
	stepValidate, stepAdmit, stepPersist, stepResolveImages, stepSecrets,
	stepNetworks, stepVolumes, stepQuota, stepContainers, stepFirewall,
	stepStart, stepHooks, stepFinalize,
}

// startTimeoutSec is the per-service start/health timeout (guide §11.1:
// default 120 s; no config key).
const startTimeoutSec = 120

// readyGraceSec is how long a container without a healthcheck must run
// without exiting before it counts as ready.
const readyGraceSec = 2

// run is the per-operation context; every step function takes it so the
// steps stay small and unit-testable. No global state.
type run struct {
	e        *Engine
	ctx      context.Context
	opID     string
	req      apitypes.DeploymentRequest
	depID    string
	willRun  bool
	specHash string
	revision int
	idMap    podman.IDMap // per-deployment userns map (persist sets it)

	project        *compose.Project
	envVars        map[string]string
	envSecretPlain map[string]string
	registryPlain  map[string][]byte // registry server -> opened plaintext
	demand         capacity.Demand
	ports          map[translate.PortKey]int
	plan           *translate.Plan
	resolvedImages map[string]string // service -> digest-pinned ref
	containerIDs   map[string]string // service -> container id
	imageBytes     int64
	hookResults    []HookResult
	result         any
	imageReleases  []func() // images held since stepResolveImages
}

// releaseImages lets deletes remove the images the operation pulled. Call
// it when the pipeline has ended, before the operation reports so: from
// then on its containers and its rows in the store protect what it uses.
func (r *run) releaseImages() {
	for _, release := range r.imageReleases {
		release()
	}
	r.imageReleases = nil
}

// createWillRun reports whether a create request starts the stack. The
// `start` field defaults to true (guide §11.3): nil means run, only an
// explicit false means created-but-stopped.
func createWillRun(req apitypes.DeploymentRequest) bool {
	return req.Start == nil || *req.Start
}

// runCreate executes the pipeline on a detached context and records the
// outcome on the operation.
func (e *Engine) runCreate(opID string, req apitypes.DeploymentRequest, specHash string) {
	ctx, cancel := context.WithCancel(e.baseCtx)
	defer cancel()
	r := &run{
		e: e, ctx: ctx, opID: opID, req: req, depID: req.DeploymentID,
		willRun: createWillRun(req), specHash: specHash,
	}
	err := e.pipeline(ctx, r)
	r.releaseImages()
	if err != nil {
		e.failCreate(ctx, r, err)
		return
	}
	e.emitCreated(ctx, r)
	if err := e.deps.Ops.Succeed(ctx, opID, r.result); err != nil {
		e.deps.Log.Error("ops succeed", "op", opID, "err", err)
	}
}

// failCreate rolls back everything the attempt created, marks the
// deployment failed with last_error, and records the canonical error on
// the operation.
func (e *Engine) failCreate(ctx context.Context, r *run, err error) {
	e.deps.Log.Error("create failed", "deployment", r.depID, "err", err)
	if rbErr := e.rollback(ctx, r); rbErr != nil {
		e.deps.Log.Error("rollback", "deployment", r.depID, "err", rbErr)
	}
	if err := e.markFailed(ctx, r, err); err != nil {
		e.deps.Log.Error("mark failed", "deployment", r.depID, "err", err)
	}
	if err := e.deps.Ops.Fail(ctx, r.opID, err); err != nil {
		e.deps.Log.Error("ops fail", "op", r.opID, "err", err)
	}
}

// pipeline runs the steps in order, recording each on the operation.
func (e *Engine) pipeline(ctx context.Context, r *run) error {
	steps := []struct {
		name string
		fn   func(context.Context, *run) error
	}{
		{stepValidate, e.stepValidate},
		{stepAdmit, e.stepAdmit},
		{stepPersist, e.stepPersist},
		{stepResolveImages, e.stepResolveImages},
		{stepSecrets, e.stepSecrets},
		{stepNetworks, e.stepNetworks},
		{stepVolumes, e.stepVolumes},
		{stepQuota, e.stepQuota},
		{stepContainers, e.stepContainers},
		{stepFirewall, e.stepFirewall},
		{stepStart, e.stepStart},
		{stepHooks, e.stepHooks},
		{stepFinalize, e.stepFinalize},
	}
	for _, s := range steps {
		if err := e.deps.Ops.Step(ctx, r.opID, s.name, apitypes.OpRunning, ""); err != nil {
			return err
		}
		if !r.willRun && (s.name == stepStart || s.name == stepHooks) {
			// start:false creates the stack without starting it
			// (guide §11.1); nothing counts against memory/CPU and
			// post_deploy scripts cannot run on unstarted containers
			// (guide §11.2: they run after the stack is started).
			_ = e.deps.Ops.Step(ctx, r.opID, s.name, apitypes.OpSucceeded, "skipped (start:false)")
			continue
		}
		if err := s.fn(ctx, r); err != nil {
			_ = e.deps.Ops.Step(ctx, r.opID, s.name, apitypes.OpFailed, err.Error())
			return err
		}
		if err := e.deps.Ops.Step(ctx, r.opID, s.name, apitypes.OpSucceeded, ""); err != nil {
			return err
		}
	}
	return nil
}

// AbandonCreate marks a stale creating deployment failed and rolls back
// everything it created (reconciler crash recovery, task 31). It is
// safe to call when no operation is in flight; the reconciler checks
// Locked first.
func (e *Engine) AbandonCreate(ctx context.Context, depID string, cause error) error {
	r := &run{e: e, ctx: ctx, depID: depID}
	req, err := e.loadSpec(ctx, depID)
	if err != nil {
		return fmt.Errorf("engine: abandon create %s: %w", depID, err)
	}
	r.req = req
	project, err := compose.Parse(ctx, []byte(req.Compose), req.Env, depID)
	if err != nil {
		e.deps.Log.Warn("abandon create: compose parse", "deployment", depID, "err", err)
	} else {
		r.project = project
		if plan, err := e.demandPlan(r); err == nil {
			r.plan = plan
		} else {
			e.deps.Log.Warn("abandon create: plan", "deployment", depID, "err", err)
		}
	}
	if err := e.rollback(ctx, r); err != nil {
		e.deps.Log.Error("abandon create: rollback", "deployment", depID, "err", err)
	}
	return e.markFailed(ctx, r, cause)
}

// specHash is the sha256 of the canonical JSON of the request with its
// sealed values as received (before at-rest encryption, which is
// non-deterministic). It is what the deployments table stores and what
// idempotency compares.
func specHash(req apitypes.DeploymentRequest) (string, error) {
	b, err := json.Marshal(req)
	if err != nil {
		return "", fmt.Errorf("engine: spec hash: %w", err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// markFailed keeps the deployment row as failed with last_error (guide
// §11.1: "the stack is stopped and the error is on the deployment and
// its operation"), holding no Podman resources, ports or quota.
func (e *Engine) markFailed(ctx context.Context, r *run, err error) error {
	ae := apierr.From(err)
	detail := apitypes.ErrorDetail{Code: ae.Code, Message: ae.Message, Details: ae.Details}
	return e.deps.Store.UpdateDeployment(ctx, r.depID, func(d *state.Deployment) {
		d.State = apitypes.StateFailed
		d.Desired = apitypes.StateStopped
		d.LastErrorJSON = mustJSON(detail)
	})
}

// opsToAPI converts a state operation row to the API operation.
func opsToAPI(op state.Operation) apitypes.Operation {
	out := apitypes.Operation{
		ID:           op.ID,
		Kind:         op.Kind,
		DeploymentID: op.DeploymentID,
		State:        op.State,
		CreatedAt:    op.CreatedAt,
		UpdatedAt:    op.UpdatedAt,
		Result:       json.RawMessage(op.ResultJSON),
	}
	if len(op.ProgressJSON) > 0 {
		_ = json.Unmarshal(op.ProgressJSON, &out.Steps)
	}
	if len(op.ErrorJSON) > 0 && string(op.ErrorJSON) != "null" {
		var ed apitypes.ErrorDetail
		if json.Unmarshal(op.ErrorJSON, &ed) == nil {
			out.Error = &ed
		}
	}
	return out
}

// mustJSON marshals v, panicking on the impossible failure.
func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// portRequests turns the project's published ports into allocator
// requests. Host-port numbers written in the compose file are ignored
// (guide §11.1: the agent allocates them).
func portRequests(p *compose.Project) []ports.Request {
	var out []ports.Request
	for _, svc := range p.Services {
		for _, pp := range svc.Ports {
			out = append(out, ports.Request{
				Service: svc.Name, ContainerPort: pp.Target, Protocol: pp.Protocol,
			})
		}
	}
	return out
}

// emitCreated appends deployment.created (guide §15.3) once a create or
// restore has finished successfully; data carries the resulting state.
func (e *Engine) emitCreated(ctx context.Context, r *run) {
	st := apitypes.StateStopped
	if r.willRun {
		st = apitypes.StateRunning
	}
	if _, err := e.deps.Store.AppendEvent(ctx, state.Event{
		Type:         apitypes.EventDeploymentCreated,
		DeploymentID: r.depID,
		DataJSON:     mustJSON(map[string]any{"state": st}),
	}); err != nil {
		e.deps.Log.Warn("append created event", "deployment", r.depID, "err", err)
	}
}
