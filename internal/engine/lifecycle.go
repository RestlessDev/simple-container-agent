// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/compose"
	"github.com/RestlessDev/simple-container-agent/internal/compose/translate"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/seal"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Lifecycle step names (guide §9.3: step names are informative and may
// grow). stepStop and stepRemove are owned by the lifecycle ops.
const (
	stepStop   = "stop"
	stepRemove = "remove"
)

// startSteps is the start pipeline: capacity recheck, container
// recreation, start in dependency order, hooks, finalize.
var startSteps = []string{stepAdmit, stepEnsureNetworks, stepContainers, stepStart, stepHooks, stepFinalize}

// stopSteps is the stop pipeline: graceful stop, finalize.
var stopSteps = []string{stepStop, stepFinalize}

// restartSteps is stop followed by the start pipeline.
var restartSteps = []string{stepStop, stepAdmit, stepEnsureNetworks, stepContainers, stepStart, stepHooks, stepFinalize}

// deleteSteps is the delete pipeline: stop, remove every trace, delete
// the row and write the tombstone.
var deleteSteps = []string{stepStop, stepRemove, stepFinalize}

// tombstoneTTL is how long a delete tombstone is kept (guide §11.4:
// 24 h), so a replayed delete is a 404.
const tombstoneTTL = 24 * time.Hour

// maxStopTimeoutS is the hard cap on the stop timeout (guide §11.4).
const maxStopTimeoutS = 300

// defaultStopTimeoutS is the stop timeout when neither the request nor
// the compose stop_grace_period sets one (guide §11.4).
const defaultStopTimeoutS = 10

// serviceLabel is the label value identifying the owning service.
const serviceLabel = "scagent.service"

// keyedMutex serializes operations per deployment id. It is a map of
// refcounted mutexes so ids that are no longer in use do not leak.
type keyedMutex struct {
	mu    sync.Mutex
	locks map[string]*refMutex
}

type refMutex struct {
	mu   sync.Mutex
	refs int
}

func newKeyedMutex() *keyedMutex {
	return &keyedMutex{locks: make(map[string]*refMutex)}
}

// Lock takes the mutex of id, creating it on first use.
func (k *keyedMutex) Lock(id string) {
	k.mu.Lock()
	lm, ok := k.locks[id]
	if !ok {
		lm = &refMutex{}
		k.locks[id] = lm
	}
	lm.refs++
	k.mu.Unlock()
	lm.mu.Lock()
}

// Unlock releases the mutex of id, dropping it when no one waits.
func (k *keyedMutex) Unlock(id string) {
	k.mu.Lock()
	lm, ok := k.locks[id]
	if !ok {
		k.mu.Unlock()
		return
	}
	lm.refs--
	if lm.refs == 0 {
		delete(k.locks, id)
	}
	k.mu.Unlock()
	lm.mu.Unlock()
}

// Locked reports whether id's mutex is currently held (the reconciler
// skips deployments with an in-flight operation, task 31).
func (k *keyedMutex) Locked(id string) bool {
	k.mu.Lock()
	lm, ok := k.locks[id]
	k.mu.Unlock()
	if !ok {
		return false
	}
	if lm.mu.TryLock() {
		lm.mu.Unlock()
		return false
	}
	return true
}

// Start starts a stopped deployment (or one service of it). It is
// idempotent: an already-running target is a no-op that returns the
// operation already succeeded. Capacity is re-checked because other
// deployments may have started meanwhile (guide §11.4); nothing is
// partially started.
func (e *Engine) Start(ctx context.Context, id, service string) (apitypes.Operation, error) {
	if !apitypes.IDPattern.MatchString(id) {
		return apitypes.Operation{}, apierr.NewCode(apierr.InvalidRequest,
			"invalid deployment_id").
			WithDetails("parameter", "deployment_id")
	}
	if err := e.requireNoInFlight(ctx, id); err != nil {
		return apitypes.Operation{}, err
	}
	if err := e.requireDeployment(ctx, id); err != nil {
		return apitypes.Operation{}, err
	}
	if err := e.requireService(ctx, id, service); err != nil {
		return apitypes.Operation{}, err
	}
	op, err := e.deps.Ops.Start(ctx, id, apitypes.OpDeploymentStart, startSteps...)
	if err != nil {
		return apitypes.Operation{}, err
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.locks.Lock(id)
		defer e.locks.Unlock(id)
		e.runStart(op.ID, id, service)
	}()
	return op, nil
}

// Stop stops a running deployment (or one service of it), gracefully
// and in reverse dependency order. timeoutS is the request value (0 =
// compose stop_grace_period, else 10 s; max 300, validated not
// clamped). Stop frees memory and CPU but keeps disk, ports and
// config. It is idempotent: an already-stopped target is a no-op.
func (e *Engine) Stop(ctx context.Context, id, service string, timeoutS int) (apitypes.Operation, error) {
	if !apitypes.IDPattern.MatchString(id) {
		return apitypes.Operation{}, apierr.NewCode(apierr.InvalidRequest,
			"invalid deployment_id").
			WithDetails("parameter", "deployment_id")
	}
	if timeoutS < 0 || timeoutS > maxStopTimeoutS {
		return apitypes.Operation{}, apierr.NewCode(apierr.InvalidRequest,
			"invalid timeout_s").
			WithDetails("parameter", "timeout_s")
	}
	if err := e.requireNoInFlight(ctx, id); err != nil {
		return apitypes.Operation{}, err
	}
	if err := e.requireDeployment(ctx, id); err != nil {
		return apitypes.Operation{}, err
	}
	if err := e.requireService(ctx, id, service); err != nil {
		return apitypes.Operation{}, err
	}
	op, err := e.deps.Ops.Start(ctx, id, apitypes.OpDeploymentStop, stopSteps...)
	if err != nil {
		return apitypes.Operation{}, err
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.locks.Lock(id)
		defer e.locks.Unlock(id)
		e.runStop(op.ID, id, service, timeoutS)
	}()
	return op, nil
}

// Restart stops then starts a deployment (or one service of it). A
// failed start leaves the deployment stopped with the error.
func (e *Engine) Restart(ctx context.Context, id, service string) (apitypes.Operation, error) {
	if !apitypes.IDPattern.MatchString(id) {
		return apitypes.Operation{}, apierr.NewCode(apierr.InvalidRequest,
			"invalid deployment_id").
			WithDetails("parameter", "deployment_id")
	}
	if err := e.requireNoInFlight(ctx, id); err != nil {
		return apitypes.Operation{}, err
	}
	if err := e.requireDeployment(ctx, id); err != nil {
		return apitypes.Operation{}, err
	}
	if err := e.requireService(ctx, id, service); err != nil {
		return apitypes.Operation{}, err
	}
	op, err := e.deps.Ops.Start(ctx, id, apitypes.OpDeploymentRestart, restartSteps...)
	if err != nil {
		return apitypes.Operation{}, err
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.locks.Lock(id)
		defer e.locks.Unlock(id)
		e.runRestart(op.ID, id, service)
	}()
	return op, nil
}

// tombstoned reports whether id was deleted within the last 24 h.
// Expired tombstones are pruned lazily.
func (e *Engine) tombstoned(ctx context.Context, id string) (time.Time, bool) {
	deletedAt, err := e.deps.Store.GetTombstone(ctx, id)
	if err != nil {
		if !errors.Is(err, state.ErrNotFound) {
			e.deps.Log.Warn("get tombstone", "deployment", id, "err", err)
		}
		return time.Time{}, false
	}
	if e.deps.Clock.Now().Sub(deletedAt) >= tombstoneTTL {
		if err := e.deps.Store.DeleteTombstone(ctx, id); err != nil {
			e.deps.Log.Warn("prune tombstone", "deployment", id, "err", err)
		}
		return time.Time{}, false
	}
	return deletedAt, true
}

// requireDeployment returns 404 when the deployment row is absent.
func (e *Engine) requireDeployment(ctx context.Context, depID string) error {
	_, err := e.deps.Store.GetDeployment(ctx, depID)
	if errors.Is(err, state.ErrNotFound) {
		return apierr.NewCode(apierr.NotFound, "deployment not found")
	}
	return err
}

// requireService returns 404 when service is not a service of the
// stored spec (guide §11.4: an unknown service name is 404).
func (e *Engine) requireService(ctx context.Context, depID, service string) error {
	if service == "" {
		return nil
	}
	spec, err := e.loadSpec(ctx, depID)
	if err != nil {
		return err
	}
	vars, err := e.envVarsFor(spec, depID)
	if err != nil {
		return err
	}
	project, err := compose.Parse(ctx, []byte(spec.Compose), vars, depID)
	if err != nil {
		return err
	}
	if !projectHasService(project, service) {
		return apierr.NewCode(apierr.NotFound, "unknown service").
			WithDetails("parameter", "service")
	}
	return nil
}

// requireNoInFlight returns 409 operation_in_progress when another
// mutating operation of the deployment is pending or running. The
// pending operation row is created synchronously before the method
// returns, so the 409 is deterministic for any request that follows.
type backupInternalKey struct{}

// MarkBackupInternal returns a context that tells the engine's lifecycle
// guards that the deployment's in-flight op belongs to a running backup
// (the orchestrator stops/snapshots/restarts within one backup op).
func MarkBackupInternal(ctx context.Context) context.Context {
	return context.WithValue(ctx, backupInternalKey{}, true)
}

func backupInternal(ctx context.Context) bool {
	v, _ := ctx.Value(backupInternalKey{}).(bool)
	return v
}

// requireNoInFlight rejects operations that would overlap another
// pending/running operation on the same deployment. The one exception:
// a backup (consistency=stop) legitimately owns the deployment while it
// runs — the orchestrator stops the stack, snapshots, and restarts it as
// part of the SAME backup op. Without a bypass, that internal stop/start
// would see the backup op itself and 409 (task 47 regression).
func (e *Engine) requireNoInFlight(ctx context.Context, depID string) error {
	opID, ok, err := e.deps.Ops.InFlight(ctx, depID)
	if err != nil {
		return err
	}
	if ok {
		if backupInternal(ctx) {
			op, gerr := e.deps.Ops.Get(ctx, opID)
			if gerr == nil && (op.Kind == apitypes.OpBackupCreate || op.Kind == apitypes.OpBackupVerify) {
				return nil
			}
		}
		return apierr.NewCode(apierr.OperationInProgress, "operation in progress").
			WithDetails("operation_id", opID)
	}
	return nil
}

// runStart executes the start pipeline on a detached context.
func (e *Engine) runStart(opID, depID, service string) {
	ctx, cancel := context.WithCancel(e.baseCtx)
	defer cancel()
	r := &run{e: e, ctx: ctx, opID: opID, depID: depID}
	if err := e.startPipeline(ctx, r, service); err != nil {
		e.failLifecycle(ctx, r, err)
		return
	}
	if err := e.deps.Ops.Succeed(ctx, opID, r.result); err != nil {
		e.deps.Log.Error("ops succeed", "op", opID, "err", err)
	}
}

// runStop executes the stop pipeline on a detached context.
func (e *Engine) runStop(opID, depID, service string, timeoutS int) {
	ctx, cancel := context.WithCancel(e.baseCtx)
	defer cancel()
	r := &run{e: e, ctx: ctx, opID: opID, depID: depID}
	if err := e.stopPipeline(ctx, r, service, timeoutS); err != nil {
		e.failLifecycle(ctx, r, err)
		return
	}
	if err := e.deps.Ops.Succeed(ctx, opID, r.result); err != nil {
		e.deps.Log.Error("ops succeed", "op", opID, "err", err)
	}
}

// runRestart executes the restart pipeline on a detached context.
func (e *Engine) runRestart(opID, depID, service string) {
	ctx, cancel := context.WithCancel(e.baseCtx)
	defer cancel()
	r := &run{e: e, ctx: ctx, opID: opID, depID: depID}
	if err := e.restartPipeline(ctx, r, service); err != nil {
		e.failLifecycle(ctx, r, err)
		return
	}
	if err := e.deps.Ops.Succeed(ctx, opID, r.result); err != nil {
		e.deps.Log.Error("ops succeed", "op", opID, "err", err)
	}
}

// startPipeline loads the stored spec, re-checks capacity, recreates
// missing containers, starts the targets in dependency order, runs the
// start hooks and finalizes.
func (e *Engine) startPipeline(ctx context.Context, r *run, service string) error {
	if err := e.loadLifecycle(ctx, r); err != nil {
		return err
	}
	if e.targetsRunning(r, service) {
		e.markNoop(ctx, r, startSteps)
		return nil
	}
	r.willRun = true
	if err := e.step(ctx, r, stepAdmit, func() error { return e.stepAdmit(ctx, r) }); err != nil {
		return err
	}
	if err := e.step(ctx, r, stepEnsureNetworks, func() error { return e.stepEnsureNetworks(ctx, r) }); err != nil {
		return err
	}
	if err := e.step(ctx, r, stepContainers, func() error { return e.ensureContainers(ctx, r) }); err != nil {
		return err
	}
	if err := e.step(ctx, r, stepStart, func() error { return e.startTargets(ctx, r, service) }); err != nil {
		return err
	}
	if err := e.step(ctx, r, stepHooks, func() error { return e.startHooks(ctx, r, service) }); err != nil {
		return err
	}
	if err := e.step(ctx, r, stepFinalize, func() error { return e.finalizeStart(ctx, r) }); err != nil {
		return err
	}
	return nil
}

// stopPipeline loads the stored spec and stops the targets in reverse
// dependency order.
func (e *Engine) stopPipeline(ctx context.Context, r *run, service string, timeoutS int) error {
	if err := e.loadLifecycle(ctx, r); err != nil {
		return err
	}
	if e.targetsStopped(r, service) {
		e.markNoop(ctx, r, stopSteps)
		return nil
	}
	if err := e.step(ctx, r, stepStop, func() error { return e.stopTargets(ctx, r, service, timeoutS) }); err != nil {
		return err
	}
	if err := e.step(ctx, r, stepFinalize, func() error { return e.finalizeStop(ctx, r) }); err != nil {
		return err
	}
	return nil
}

// restartPipeline stops then starts. A failed start leaves the
// deployment stopped with the error (failLifecycle).
func (e *Engine) restartPipeline(ctx context.Context, r *run, service string) error {
	if err := e.loadLifecycle(ctx, r); err != nil {
		return err
	}
	if err := e.step(ctx, r, stepStop, func() error { return e.stopTargets(ctx, r, service, 0) }); err != nil {
		return err
	}
	r.willRun = true
	if err := e.step(ctx, r, stepAdmit, func() error { return e.stepAdmit(ctx, r) }); err != nil {
		return err
	}
	if err := e.step(ctx, r, stepEnsureNetworks, func() error { return e.stepEnsureNetworks(ctx, r) }); err != nil {
		return err
	}
	if err := e.step(ctx, r, stepContainers, func() error { return e.ensureContainers(ctx, r) }); err != nil {
		return err
	}
	if err := e.step(ctx, r, stepStart, func() error { return e.startTargets(ctx, r, service) }); err != nil {
		return err
	}
	if err := e.step(ctx, r, stepHooks, func() error { return e.startHooks(ctx, r, service) }); err != nil {
		return err
	}
	if err := e.step(ctx, r, stepFinalize, func() error { return e.finalizeStart(ctx, r) }); err != nil {
		return err
	}
	return nil
}

// step records one operation step around fn.
func (e *Engine) step(ctx context.Context, r *run, name string, fn func() error) error {
	return e.stepDetail(ctx, r, name, func() (string, error) {
		return "", fn()
	})
}

// stepDetail records one operation step around fn, keeping the detail
// fn returns on success (e.g. "orphaned volumes kept: ...").
func (e *Engine) stepDetail(ctx context.Context, r *run, name string, fn func() (string, error)) error {
	if err := e.deps.Ops.Step(ctx, r.opID, name, apitypes.OpRunning, ""); err != nil {
		return err
	}
	detail, err := fn()
	if err != nil {
		_ = e.deps.Ops.Step(ctx, r.opID, name, apitypes.OpFailed, err.Error())
		return err
	}
	return e.deps.Ops.Step(ctx, r.opID, name, apitypes.OpSucceeded, detail)
}

// markNoop records every step of a no-op operation as succeeded
// (guide §11.4: a no-op may return the operation already succeeded).
func (e *Engine) markNoop(ctx context.Context, r *run, steps []string) {
	for _, name := range steps {
		_ = e.deps.Ops.Step(ctx, r.opID, name, apitypes.OpSucceeded, "no-op")
	}
}

// loadSpec loads the stored spec of a deployment and opens its
// at-rest sealed values, so lifecycle ops see the same request the
// create pipeline validated.
func (e *Engine) loadSpec(ctx context.Context, depID string) (apitypes.DeploymentRequest, error) {
	return e.loadSpecFallback(ctx, depID, nil)
}

// loadSpecFallback is loadSpec, except that when the stored secrets can
// no longer be opened (errSecretsNotHeld) and fallback is non-nil, the
// fallback request's sealed secrets are used instead. Update uses it
// with the incoming request so a CP can recover by re-sending secrets.
func (e *Engine) loadSpecFallback(ctx context.Context, depID string, fallback *apitypes.DeploymentRequest) (apitypes.DeploymentRequest, error) {
	dep, err := e.deps.Store.GetDeployment(ctx, depID)
	if err != nil {
		return apitypes.DeploymentRequest{}, err
	}
	var spec apitypes.DeploymentRequest
	if err := json.Unmarshal(dep.SpecJSON, &spec); err != nil {
		return apitypes.DeploymentRequest{}, fmt.Errorf("engine: spec of %s: %w", depID, err)
	}
	if err := e.openSpecSecrets(&spec); err != nil {
		if fallback == nil || !isSecretsNotHeld(err) {
			return apitypes.DeploymentRequest{}, err
		}
		spec.EnvSecret = fallback.EnvSecret
		spec.RegistryAuth = fallback.RegistryAuth
	}
	return spec, nil
}

// openSpecSecrets replaces the at-rest encrypted secrets of a stored
// spec with the sealed values they wrap.
func (e *Engine) openSpecSecrets(spec *apitypes.DeploymentRequest) error {
	if spec.EnvSecret != nil {
		opened, err := e.decryptAtRest(spec.EnvSecret.Sealed)
		if err != nil {
			return err
		}
		spec.EnvSecret = &apitypes.EnvSecret{Sealed: opened}
	}
	if len(spec.RegistryAuth) > 0 {
		out := make([]apitypes.RegistryAuth, len(spec.RegistryAuth))
		copy(out, spec.RegistryAuth)
		for i := range out {
			opened, err := e.decryptAtRest(out[i].Sealed)
			if err != nil {
				return err
			}
			out[i].Sealed = opened
		}
		spec.RegistryAuth = out
	}
	return nil
}

// envVarsFor builds the interpolation variables of a stored spec: the
// plaintext env plus the opened env_secret.
func (e *Engine) envVarsFor(spec apitypes.DeploymentRequest, depID string) (map[string]string, error) {
	vars := make(map[string]string, len(spec.Env))
	for k, v := range spec.Env {
		vars[k] = v
	}
	if spec.EnvSecret == nil {
		return vars, nil
	}
	plain, err := e.deps.Sealer.Open(spec.EnvSecret.Sealed, seal.AADEnvSecret(depID))
	if err != nil {
		return nil, apierr.NewCode(apierr.InvalidSealedValue, "invalid env_secret").
			WithDetails("parameter", "env_secret")
	}
	var out map[string]string
	if err := json.Unmarshal(plain, &out); err != nil {
		clear(plain)
		return nil, apierr.NewCode(apierr.InvalidSealedValue, "invalid env_secret").
			WithDetails("parameter", "env_secret")
	}
	clear(plain)
	for name, val := range out {
		vars[name] = val
	}
	return vars, nil
}

// loadLifecycle loads the stored spec, parses and normalizes the
// project, rebuilds the plan from the kept port allocations and finds
// the existing containers by label. It is the shared front half of
// every lifecycle op.
func (e *Engine) loadLifecycle(ctx context.Context, r *run) error {
	spec, err := e.loadSpec(ctx, r.depID)
	if err != nil {
		return err
	}
	r.req = spec
	vars, err := e.envVarsFor(spec, r.depID)
	if err != nil {
		return err
	}
	project, err := compose.Parse(ctx, []byte(spec.Compose), vars, r.depID)
	if err != nil {
		return err
	}
	r.project = project
	r.envVars = vars
	if err := e.normalizeProject(r); err != nil {
		return err
	}
	plan, err := e.lifecyclePlan(r)
	if err != nil {
		return err
	}
	r.plan = plan
	containers, err := e.deps.Podman.ListContainers(ctx, map[string]string{deploymentLabel: r.depID})
	if err != nil {
		return err
	}
	r.containerIDs = make(map[string]string, len(plan.Containers))
	for _, c := range containers {
		if svc := c.Labels[serviceLabel]; svc != "" {
			r.containerIDs[svc] = c.ID
		}
	}
	return nil
}

// lifecyclePlan rebuilds the plan of a stored deployment: the kept
// port allocations and the original image refs (the digest pin is not
// needed to recreate a container whose image is already local). A
// failed create rolled back its allocations, so published ports fall
// back to zero — the plan is still needed for the resource names.
func (e *Engine) lifecyclePlan(r *run) (*translate.Plan, error) {
	images := make(map[string]string, len(r.project.Services))
	for _, svc := range r.project.Services {
		images[svc.Name] = svc.Image
	}
	return e.lifecyclePlanImages(r, images)
}

// lifecyclePlanImages is lifecyclePlan with an explicit image map.
func (e *Engine) lifecyclePlanImages(r *run, images map[string]string) (*translate.Plan, error) {
	allocs, err := e.deps.Ports.ForDeployment(r.ctx, r.depID)
	if err != nil {
		return nil, err
	}
	portsMap := make(map[translate.PortKey]int, len(allocs))
	for k, hp := range allocs {
		portsMap[translate.PortKey{Service: k.Service, Port: k.ContainerPort, Proto: k.Protocol}] = hp
	}
	for _, svc := range r.project.Services {
		for _, pp := range svc.Ports {
			key := translate.PortKey{Service: svc.Name, Port: pp.Target, Proto: pp.Protocol}
			if _, ok := portsMap[key]; !ok {
				portsMap[key] = 0
			}
		}
	}
	return translate.Translate(translate.Input{
		DeploymentID:   r.depID,
		Revision:       1,
		Project:        r.project,
		Ports:          portsMap,
		Limits:         stackDisk(r.req),
		ResolvedImages: images,
		Defaults:       e.deps.Cfg.Defaults,
		Log:            e.deps.Cfg.Logs,
		IDMap:          e.deployIDMap(r.ctx, r.depID),
		Profiles:       profilesFor(r.req),
		Nested:         e.nestedSettings(),

		BuilderAppArmorProfile: e.deps.BuilderAppArmorProfile,
	})
}

// ensureContainers recreates containers that are missing from Podman
// from the stored spec. It is the reconciler's shared path (task 31).
func (e *Engine) ensureContainers(ctx context.Context, r *run) error {
	for _, cp := range r.plan.Containers {
		if r.containerIDs[cp.Service] != "" {
			continue
		}
		id, err := e.deps.Podman.CreateContainer(ctx, cp.Spec)
		if err != nil {
			return err
		}
		r.containerIDs[cp.Service] = id
	}
	return nil
}

// targetsRunning reports whether every target service is already
// running, making the start a no-op.
func (e *Engine) targetsRunning(r *run, service string) bool {
	for _, cp := range r.plan.Containers {
		if service != "" && cp.Service != service {
			continue
		}
		id := r.containerIDs[cp.Service]
		if id == "" {
			return false
		}
		info, err := e.deps.Podman.InspectContainer(r.ctx, id)
		if err != nil || info.State != "running" {
			return false
		}
	}
	return true
}

// targetsStopped reports whether every target service is already
// stopped (or has no container), making the stop a no-op.
func (e *Engine) targetsStopped(r *run, service string) bool {
	for _, cp := range r.plan.Containers {
		if service != "" && cp.Service != service {
			continue
		}
		id := r.containerIDs[cp.Service]
		if id == "" {
			continue // nothing to stop
		}
		info, err := e.deps.Podman.InspectContainer(r.ctx, id)
		if err != nil || info.State == "running" {
			return false
		}
	}
	return true
}

// startTargets starts the target services in dependency order. With a
// service parameter, only that service and any not-running depends_on
// dependencies start (the guide is silent on dependencies, so this
// conservative rule is documented here); unrelated services stay as
// they are. Already-running targets are skipped.
func (e *Engine) startTargets(ctx context.Context, r *run, service string) error {
	targets := e.targetSet(r, service)
	for _, cp := range r.plan.Containers {
		if !targets[cp.Service] {
			continue
		}
		for _, dep := range cp.WaitFor {
			if err := e.waitForDependency(ctx, r, dep); err != nil {
				return err
			}
		}
		id := r.containerIDs[cp.Service]
		info, err := e.deps.Podman.InspectContainer(ctx, id)
		if err != nil {
			return err
		}
		if info.State == "running" {
			continue
		}
		if err := e.deps.Podman.StartContainer(ctx, id); err != nil {
			return err
		}
		if err := e.waitReady(ctx, r, cp); err != nil {
			return err
		}
	}
	return nil
}

// targetSet returns the services to act on: the target plus every
// transitive depends_on dependency, or every service when service is
// empty.
func (e *Engine) targetSet(r *run, service string) map[string]bool {
	out := map[string]bool{}
	if service == "" {
		for _, cp := range r.plan.Containers {
			out[cp.Service] = true
		}
		return out
	}
	var add func(name string)
	add = func(name string) {
		if out[name] {
			return
		}
		out[name] = true
		for _, cp := range r.plan.Containers {
			if cp.Service != name {
				continue
			}
			for _, dep := range cp.WaitFor {
				add(dep.Service)
			}
		}
	}
	add(service)
	return out
}

// stopTargets stops the target services in reverse dependency order.
// With a service parameter, only that service stops (guide §11.4:
// "?service= stops one service"); the whole stack otherwise. The stop
// timeout is the request value, else the compose stop_grace_period,
// else 10 s.
func (e *Engine) stopTargets(ctx context.Context, r *run, service string, timeoutS int) error {
	targets := map[string]bool{}
	if service == "" {
		for _, cp := range r.plan.Containers {
			targets[cp.Service] = true
		}
	} else {
		targets[service] = true
	}
	for i := len(r.plan.Containers) - 1; i >= 0; i-- {
		cp := r.plan.Containers[i]
		if !targets[cp.Service] {
			continue
		}
		id := r.containerIDs[cp.Service]
		if id == "" {
			continue
		}
		info, err := e.deps.Podman.InspectContainer(ctx, id)
		if err != nil {
			return err
		}
		if info.State != "running" {
			continue
		}
		if err := e.deps.Podman.StopContainer(ctx, id, e.stopTimeoutFor(r, cp.Service, timeoutS)); err != nil {
			return err
		}
	}
	return nil
}

// stopTimeoutFor is the stop timeout of one service: the request
// value, else the compose stop_grace_period, else 10 s.
func (e *Engine) stopTimeoutFor(r *run, service string, timeoutS int) int {
	if timeoutS > 0 {
		return timeoutS
	}
	for _, svc := range r.project.Services {
		if svc.Name == service && svc.StopGracePeriod > 0 {
			return int(svc.StopGracePeriod.Seconds())
		}
	}
	return defaultStopTimeoutS
}

// startHooks runs the start hooks of the target services (every_start
// always; run:once only the first time, keyed in hook_runs).
func (e *Engine) startHooks(ctx context.Context, r *run, service string) error {
	var steps []apitypes.PostDeployStep
	for _, h := range r.req.PostDeploy {
		if service == "" || h.Service == service {
			steps = append(steps, h)
		}
	}
	results, err := e.runHooks(ctx, r, steps, TriggerStart)
	if err != nil {
		return err
	}
	r.hookResults = results
	var lines []string
	for _, res := range results {
		lines = append(lines, hookDetail(res))
	}
	if len(lines) > 0 {
		_ = e.deps.Ops.Step(ctx, r.opID, stepHooks, apitypes.OpRunning, strings.Join(lines, "; "))
	}
	return nil
}

// finalizeStart marks the deployment running and builds the result
// deployment object.
func (e *Engine) finalizeStart(ctx context.Context, r *run) error {
	d := e.buildResult(r, apitypes.StateRunning)
	r.result = resultWithHooks(d, r.hookResults)
	if err := e.deps.Store.UpdateDeployment(ctx, r.depID, func(d *state.Deployment) {
		d.State = apitypes.StateRunning
		d.Desired = apitypes.StateRunning
		d.LastErrorJSON = []byte("null")
	}); err != nil {
		return err
	}
	e.emitStateChanged(ctx, r.depID, apitypes.StateRunning)
	return nil
}

// finalizeStop marks the deployment stopped. Memory and CPU are freed
// (the ledger counts only running deployments); disk, ports and config
// are kept.
func (e *Engine) finalizeStop(ctx context.Context, r *run) error {
	if err := e.deps.Store.UpdateDeployment(ctx, r.depID, func(d *state.Deployment) {
		d.State = apitypes.StateStopped
		d.Desired = apitypes.StateStopped
		d.LastErrorJSON = []byte("null")
	}); err != nil {
		return err
	}
	e.emitStateChanged(ctx, r.depID, apitypes.StateStopped)
	return nil
}

// emitStateChanged appends the deployment.state_changed event
// (guide §15.3).
func (e *Engine) emitStateChanged(ctx context.Context, depID, st string) {
	if _, err := e.deps.Store.AppendEvent(ctx, state.Event{
		Type:         apitypes.EventDeploymentStateChanged,
		DeploymentID: depID,
		DataJSON:     mustJSON(map[string]any{"state": st}),
	}); err != nil {
		e.deps.Log.Warn("append state_changed event", "deployment", depID, "err", err)
	}
}

// failLifecycle records the canonical error on the deployment and
// fails the operation. A running deployment that failed a stop or
// restart is left stopped (desired state first; the reconciler
// finishes the work).
func (e *Engine) failLifecycle(ctx context.Context, r *run, err error) {
	e.deps.Log.Error("lifecycle failed", "deployment", r.depID, "err", err)
	ae := apierr.From(err)
	detail := apitypes.ErrorDetail{Code: ae.Code, Message: ae.Message, Details: ae.Details}
	if err := e.deps.Store.UpdateDeployment(ctx, r.depID, func(d *state.Deployment) {
		d.LastErrorJSON = mustJSON(detail)
		if d.State == apitypes.StateRunning {
			d.State = apitypes.StateStopped
			d.Desired = apitypes.StateStopped
		}
	}); err != nil {
		e.deps.Log.Error("mark failed", "deployment", r.depID, "err", err)
	}
	if err := e.deps.Ops.Fail(ctx, r.opID, err); err != nil {
		e.deps.Log.Error("ops fail", "op", r.opID, "err", err)
	}
}
