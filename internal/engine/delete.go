// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"errors"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// DeleteOptions controls what a delete removes.
type DeleteOptions struct {
	PurgeVolumes bool // default true; use DefaultDeleteOptions()
}

// DefaultDeleteOptions returns the guide §11.4 defaults: volumes are
// purged.
func DefaultDeleteOptions() DeleteOptions {
	return DeleteOptions{PurgeVolumes: true}
}

// Delete removes every trace of a deployment: containers (force),
// firewall entries, networks, volumes (unless purge_volumes=false),
// secrets, images no longer used by any other deployment, quota
// projects, port allocations and the database record. A tombstone of
// id and deletion time is kept 24 h, so a second delete is 404
// (guide §11.4). The operation result is {freed_bytes, removed} plus
// kept.volumes when volumes survive.
func (e *Engine) Delete(ctx context.Context, id string, opts DeleteOptions) (apitypes.Operation, error) {
	if !apitypes.IDPattern.MatchString(id) {
		return apitypes.Operation{}, apierr.NewCode(apierr.InvalidRequest,
			"invalid deployment_id").
			WithDetails("parameter", "deployment_id")
	}
	if err := e.requireNoInFlight(ctx, id); err != nil {
		return apitypes.Operation{}, err
	}
	if _, ok := e.tombstoned(ctx, id); ok {
		return apitypes.Operation{}, apierr.NewCode(apierr.NotFound, "deployment not found")
	}
	if err := e.requireDeployment(ctx, id); err != nil {
		return apitypes.Operation{}, err
	}
	op, err := e.deps.Ops.Start(ctx, id, apitypes.OpDeploymentDelete, deleteSteps...)
	if err != nil {
		return apitypes.Operation{}, err
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.locks.Lock(id)
		defer e.locks.Unlock(id)
		e.runDelete(op.ID, id, opts)
	}()
	return op, nil
}

// runDelete executes the delete pipeline on a detached context.
func (e *Engine) runDelete(opID, depID string, opts DeleteOptions) {
	ctx, cancel := context.WithCancel(e.baseCtx)
	defer cancel()
	r := &run{e: e, ctx: ctx, opID: opID, depID: depID}
	if err := e.deletePipeline(ctx, r, opts); err != nil {
		e.failDelete(ctx, r, err)
		return
	}
	if err := e.deps.Ops.Succeed(ctx, opID, r.result); err != nil {
		e.deps.Log.Error("ops succeed", "op", opID, "err", err)
	}
}

// deletePipeline marks the deployment deleting (desired state first,
// so the reconciler can finish after a crash), stops the services,
// removes every trace and deletes the row.
func (e *Engine) deletePipeline(ctx context.Context, r *run, opts DeleteOptions) error {
	if err := e.deps.Store.UpdateDeployment(ctx, r.depID, func(d *state.Deployment) {
		d.State = apitypes.StateDeleting
		d.Desired = apitypes.StateStopped
	}); err != nil {
		return err
	}
	if err := e.loadLifecycle(ctx, r); err != nil {
		return err
	}
	if err := e.step(ctx, r, stepStop, func() error { return e.stopTargets(ctx, r, "", 0) }); err != nil {
		return err
	}
	if err := e.step(ctx, r, stepRemove, func() error { return e.removeStack(ctx, r, opts) }); err != nil {
		return err
	}
	if err := e.step(ctx, r, stepFinalize, func() error { return e.finalizeDelete(ctx, r) }); err != nil {
		return err
	}
	return nil
}

// removeStack removes every trace in the enforced order: containers
// (force), firewall apply, networks, volumes, secrets, images, quota
// project, port release. Podman refuses network removal while
// containers exist, so the order is not optional. A not-found is
// success (retry of a partially failed delete); removed counts what
// was actually removed.
func (e *Engine) removeStack(ctx context.Context, r *run, opts DeleteOptions) error {
	removed := apitypes.DeleteRemoved{}

	// 1. containers (force).
	containers, err := e.deps.Podman.ListContainers(ctx, map[string]string{deploymentLabel: r.depID})
	if err != nil {
		return err
	}
	for _, c := range containers {
		if err := e.deps.Podman.RemoveContainer(ctx, c.ID, true); err != nil {
			return err
		}
		removed.Containers++
	}

	// 2. firewall apply: drop the rules for its ports and subnets.
	if err := e.deps.Firewall.Apply(ctx); err != nil {
		return err
	}

	// 3. networks.
	for _, n := range r.plan.Networks {
		if err := e.deps.Podman.RemoveNetwork(ctx, n.Name); err != nil {
			if !errors.Is(err, podman.ErrNotFound) {
				return err
			}
			continue
		}
		removed.Networks++
	}

	// 4. volumes (kept when purge_volumes=false, with their quota).
	var kept []string
	for _, v := range r.plan.Volumes {
		if !opts.PurgeVolumes {
			kept = append(kept, volumeBaseName(v.Name))
			continue
		}
		if err := e.deps.Podman.RemoveVolume(ctx, v.Name, true); err != nil {
			if !errors.Is(err, podman.ErrNotFound) {
				return err
			}
			continue
		}
		removed.Volumes++
	}

	// 5. secrets.
	for _, s := range r.plan.Secrets {
		if err := e.deps.Podman.RemoveSecret(ctx, s.Name); err != nil {
			if !errors.Is(err, podman.ErrNotFound) {
				return err
			}
			continue
		}
		removed.Secrets++
	}

	// 6. images no longer used by any other deployment. force=false:
	// a 409 (in use) is success and not counted.
	for _, svc := range r.project.Services {
		err := e.deps.Podman.RemoveImage(ctx, svc.Image, false)
		if err == nil {
			removed.Images++
			continue
		}
		if errors.Is(err, podman.ErrNotFound) || errors.Is(err, podman.ErrConflict) {
			continue
		}
		return err
	}

	// 7. quota project. With purge_volumes=false the volume quotas
	// survive, so Release (which drops every quota of the deployment)
	// is skipped; the layer quotas survive too until task 27.
	if opts.PurgeVolumes {
		if err := e.deps.Quota.Release(ctx, r.depID); err != nil {
			return err
		}
	}

	// 8. port release.
	if err := e.deps.Ports.Release(ctx, r.depID); err != nil {
		return err
	}

	res := apitypes.DeleteResult{
		FreedBytes: e.freedBytes(r),
		Removed:    removed,
	}
	if len(kept) > 0 {
		res.Kept = &apitypes.DeleteKept{Volumes: kept}
	}
	r.result = res
	return nil
}

// freedBytes is the disk the deployment's volumes and layers would
// free: the sum of the volume quotas and layer quotas of the spec.
// (The quota backend Usage, task 27, will measure actual usage.)
func (e *Engine) freedBytes(r *run) int64 {
	var freed int64
	for _, v := range r.req.Volumes {
		if v.QuotaBytes != nil {
			freed += *v.QuotaBytes
		}
	}
	for _, s := range r.req.Services {
		if s.Resources != nil && s.Resources.LayerQuotaBytes != nil {
			freed += *s.Resources.LayerQuotaBytes
		}
	}
	return freed
}

// finalizeDelete deletes the database record (the tombstone is written
// in the same transaction) and emits deployment.deleted.
func (e *Engine) finalizeDelete(ctx context.Context, r *run) error {
	if err := e.deps.Store.DeleteDeployment(ctx, r.depID); err != nil {
		return err
	}
	if _, err := e.deps.Store.AppendEvent(ctx, state.Event{
		Type:         apitypes.EventDeploymentDeleted,
		DeploymentID: r.depID,
		DataJSON:     []byte("{}"),
	}); err != nil {
		e.deps.Log.Warn("append deleted event", "deployment", r.depID, "err", err)
	}
	return nil
}

// failDelete leaves the deployment row as deleting (the reconciler
// finishes the removal) and fails the operation, so a second Delete
// retries.
func (e *Engine) failDelete(ctx context.Context, r *run, err error) {
	e.deps.Log.Error("delete failed", "deployment", r.depID, "err", err)
	ae := apierr.From(err)
	detail := apitypes.ErrorDetail{Code: ae.Code, Message: ae.Message, Details: ae.Details}
	if err := e.deps.Store.UpdateDeployment(ctx, r.depID, func(d *state.Deployment) {
		d.LastErrorJSON = mustJSON(detail)
	}); err != nil {
		e.deps.Log.Error("mark failed", "deployment", r.depID, "err", err)
	}
	if err := e.deps.Ops.Fail(ctx, r.opID, err); err != nil {
		e.deps.Log.Error("ops fail", "op", r.opID, "err", err)
	}
}
