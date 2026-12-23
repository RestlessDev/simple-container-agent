// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/compose"
	"github.com/RestlessDev/simple-container-agent/internal/compose/translate"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/ports"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Update step names (guide §9.3: step names are informative and may
// grow).
const (
	stepDiff  = "diff"
	stepApply = "apply"
)

// updateSteps is the PUT pipeline: validate → admit (delta) → persist
// (save revision, bump) → resolve_images → diff → apply → firewall →
// finalize.
var updateSteps = []string{stepValidate, stepAdmit, stepPersist, stepResolveImages, stepDiff, stepApply, stepFirewall, stepFinalize}

// patchSteps is the PATCH pipeline: validate → admit (delta) → persist
// → diff → apply → firewall → finalize. No image pulls: the patch
// table cannot change images.
var patchSteps = []string{stepValidate, stepAdmit, stepPersist, stepDiff, stepApply, stepFirewall, stepFinalize}

// redeploySteps is the redeploy pipeline: resolve_images (re-pull) →
// diff → apply → firewall → finalize.
var redeploySteps = []string{stepResolveImages, stepDiff, stepApply, stepFirewall, stepFinalize}

// UpdateOptions controls what an update removes.
type UpdateOptions struct {
	PruneVolumes bool // ?prune_volumes=true: remove orphaned volumes after success
}

// Update replaces the desired spec of a deployment (guide §11.5, PUT).
// Volumes are preserved; ports stay stable for unchanged keys; capacity
// is re-checked for the delta; a failed update rolls back to the
// previous revision. An identical spec is a no-op (no revision bump).
func (e *Engine) Update(ctx context.Context, id string, req apitypes.DeploymentRequest, opts UpdateOptions) (apitypes.Operation, error) {
	if !apitypes.IDPattern.MatchString(id) {
		return apitypes.Operation{}, apierr.NewCode(apierr.InvalidRequest,
			"invalid deployment_id").
			WithDetails("parameter", "deployment_id")
	}
	if req.DeploymentID != "" && req.DeploymentID != id {
		return apitypes.Operation{}, apierr.NewCode(apierr.IDMismatch,
			"deployment_id does not match the path").
			WithDetails("parameter", "deployment_id")
	}
	if req.RestoreFrom != nil {
		return apitypes.Operation{}, apierr.NewCode(apierr.InvalidRequest,
			"restore_from is not allowed in an update").
			WithDetails("parameter", "restore_from")
	}
	req.DeploymentID = id
	if err := e.requireNoInFlight(ctx, id); err != nil {
		return apitypes.Operation{}, err
	}
	if err := e.requireDeployment(ctx, id); err != nil {
		return apitypes.Operation{}, err
	}
	op, err := e.deps.Ops.Start(ctx, id, apitypes.OpDeploymentUpdate, updateSteps...)
	if err != nil {
		return apitypes.Operation{}, err
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.locks.Lock(id)
		defer e.locks.Unlock(id)
		e.runUpdate(op.ID, id, req, opts)
	}()
	return op, nil
}

// runUpdate executes the update pipeline on a detached context.
func (e *Engine) runUpdate(opID, depID string, req apitypes.DeploymentRequest, opts UpdateOptions) {
	ctx, cancel := context.WithCancel(e.baseCtx)
	defer cancel()
	r := &run{e: e, ctx: ctx, opID: opID, depID: depID, req: req}
	err := e.updatePipeline(ctx, r, opts)
	r.releaseImages()
	if err != nil {
		e.failUpdate(ctx, r, err)
		return
	}
	if err := e.deps.Ops.Succeed(ctx, opID, r.result); err != nil {
		e.deps.Log.Error("ops succeed", "op", opID, "err", err)
	}
}

// updatePipeline converges the deployment to the new plan. The old
// spec is saved as the current revision before the new one is applied,
// so a failure can roll back.
func (e *Engine) updatePipeline(ctx context.Context, r *run, opts UpdateOptions) error {
	dep, err := e.deps.Store.GetDeployment(ctx, r.depID)
	if err != nil {
		return err
	}
	oldPlan, oldSpec, err := e.oldPlan(ctx, r)
	if err != nil {
		return err
	}
	running, err := e.runningByService(ctx, r.depID)
	if err != nil {
		return err
	}
	r.willRun = dep.Desired == apitypes.StateRunning

	// No-op: an identical spec does not bump the revision.
	newHash, err := specHash(r.req)
	if err != nil {
		return err
	}
	// ... unless the stored secrets can no longer be opened (persist_secrets
	// false after a reboot): then the identical re-sent spec is persisted
	// so its secrets are held again.
	if newHash == dep.SpecHash && e.secretsHeld(ctx, r.depID) {
		e.markNoop(ctx, r, updateSteps)
		return nil
	}

	if err := e.step(ctx, r, stepValidate, func() error { return e.stepValidate(ctx, r) }); err != nil {
		return err
	}
	if err := e.step(ctx, r, stepAdmit, func() error { return e.stepAdmit(ctx, r) }); err != nil {
		return err
	}
	if err := e.step(ctx, r, stepPersist, func() error { return e.stepPersistUpdate(ctx, r, dep) }); err != nil {
		return err
	}
	if err := e.step(ctx, r, stepResolveImages, func() error { return e.stepResolveImages(ctx, r) }); err != nil {
		return err
	}
	var diff Diff
	if err := e.step(ctx, r, stepDiff, func() error {
		plan, err := e.realPlan(r)
		if err != nil {
			return err
		}
		r.plan = plan
		diff = diffPlans(oldPlan, plan, running)
		return nil
	}); err != nil {
		return err
	}
	if err := e.stepDetail(ctx, r, stepApply, func() (string, error) { return e.applyDiff(ctx, r, diff, opts, false) }); err != nil {
		return err
	}
	if err := e.step(ctx, r, stepFirewall, func() error {
		if !firewallNeeded(diff, oldSpec, r.req, oldPlan, r.plan) {
			return nil
		}
		return e.stepFirewall(ctx, r)
	}); err != nil {
		return err
	}
	if err := e.step(ctx, r, stepFinalize, func() error { return e.finalizeUpdate(ctx, r, dep, oldPlan) }); err != nil {
		return err
	}
	return nil
}

// oldPlan loads the stored spec, parses and normalizes the project and
// rebuilds the plan from the kept port allocations. The images are the
// digest-pinned refs of the running containers, so the diff compares
// digests, not refs (a redeploy with an unchanged digest is a no-op).
func (e *Engine) oldPlan(ctx context.Context, r *run) (*translate.Plan, apitypes.DeploymentRequest, error) {
	spec, err := e.loadSpecFallback(ctx, r.depID, &r.req)
	if err != nil {
		return nil, apitypes.DeploymentRequest{}, err
	}
	vars, err := e.envVarsFor(spec, r.depID)
	if err != nil {
		return nil, apitypes.DeploymentRequest{}, err
	}
	project, err := compose.Parse(ctx, []byte(spec.Compose), vars, r.depID)
	if err != nil {
		return nil, apitypes.DeploymentRequest{}, err
	}
	old := &run{e: e, ctx: ctx, opID: r.opID, depID: r.depID, req: spec, project: project, envVars: vars}
	if err := e.normalizeProject(old); err != nil {
		return nil, apitypes.DeploymentRequest{}, err
	}
	containers, err := e.deps.Podman.ListContainers(ctx, map[string]string{deploymentLabel: r.depID})
	if err != nil {
		return nil, apitypes.DeploymentRequest{}, err
	}
	r.containerIDs = make(map[string]string, len(project.Services))
	images := make(map[string]string, len(project.Services))
	for _, svc := range project.Services {
		images[svc.Name] = svc.Image
	}
	for _, c := range containers {
		if svc := c.Labels[serviceLabel]; svc != "" {
			r.containerIDs[svc] = c.ID
			if c.Image != "" {
				images[svc] = c.Image
			}
		}
	}
	plan, err := e.lifecyclePlanImages(old, images)
	if err != nil {
		return nil, apitypes.DeploymentRequest{}, err
	}
	return plan, spec, nil
}

// runningByService maps service name to the current container info.
func (e *Engine) runningByService(ctx context.Context, depID string) (map[string]podman.ContainerInfo, error) {
	containers, err := e.deps.Podman.ListContainers(ctx, map[string]string{deploymentLabel: depID})
	if err != nil {
		return nil, err
	}
	out := make(map[string]podman.ContainerInfo, len(containers))
	for _, c := range containers {
		if svc := c.Labels[serviceLabel]; svc != "" {
			out[svc] = c
		}
	}
	return out, nil
}

// stepPersistUpdate saves the current spec as its revision, allocates
// the new ports (stable for unchanged keys), releases removed keys and
// bumps the deployment to the new revision with state updating.
func (e *Engine) stepPersistUpdate(ctx context.Context, r *run, dep state.Deployment) error {
	// A newly requested nested profile needs a larger userns range:
	// grow it in place (same base, so no file changes owner) or refuse.
	if need := e.idmapBlocksFor(r.req); need > max(dep.IDMapBlocks, 1) {
		if err := e.deps.Store.GrowIDMap(ctx, r.depID, need); err != nil {
			return errIDMap(err)
		}
		r.idMap = e.deployIDMap(ctx, r.depID)
	}
	if err := e.deps.Store.SaveRevision(ctx, r.depID, dep.Revision, dep.SpecJSON, dep.SpecHash); err != nil {
		return err
	}
	allocs, err := e.deps.Ports.Allocate(ctx, r.depID, portRequests(r.project))
	if err != nil {
		return err
	}
	// Allocate returns every existing allocation of the deployment plus
	// new ones; keep only the keys the new spec actually publishes, so
	// removed keys are not mistaken for live ones below.
	r.ports = make(map[translate.PortKey]int, len(portRequests(r.project)))
	for _, rq := range portRequests(r.project) {
		key := ports.Key{Service: rq.Service, ContainerPort: rq.ContainerPort, Protocol: rq.Protocol}
		if hp, ok := allocs[key]; ok {
			r.ports[translate.PortKey{Service: rq.Service, Port: rq.ContainerPort, Proto: rq.Protocol}] = hp
		}
	}
	// Release keys the new spec no longer publishes.
	oldAllocs, err := e.deps.Ports.ForDeployment(ctx, r.depID)
	if err != nil {
		return err
	}
	var removed []ports.Key
	for k := range oldAllocs {
		if _, ok := r.ports[translate.PortKey{Service: k.Service, Port: k.ContainerPort, Proto: k.Protocol}]; !ok {
			removed = append(removed, ports.Key{Service: k.Service, ContainerPort: k.ContainerPort, Protocol: k.Protocol})
		}
	}
	if len(removed) > 0 {
		if err := e.deps.Ports.ReleaseKeys(ctx, r.depID, removed); err != nil {
			return err
		}
	}
	spec := r.req
	if err := e.atRestSeal(&spec); err != nil {
		return err
	}
	specJSON, err := json.Marshal(spec)
	if err != nil {
		return err
	}
	r.revision = dep.Revision + 1
	return e.deps.Store.UpdateDeployment(ctx, r.depID, func(d *state.Deployment) {
		d.State = apitypes.StateUpdating
		d.SpecJSON = specJSON
		d.SpecHash = r.specHash
		d.Revision = r.revision
		d.HostnamesJSON = mustJSON(r.req.Hostnames)
		d.LastErrorJSON = []byte("null")
	})
}

// portsKey mirrors ports.Key for ReleaseKeys.
type portsKey struct {
	Service       string
	ContainerPort int
	Protocol      string
}

// applyDiff converges the running stack to the diff. A recreated
// service first stops its transitive dependents (reverse order) so
// nothing runs against a half-replaced dependency, then removes the
// old container, creates the new one and starts it, then restarts the
// dependents. Volumes and networks are reused by name; volumes removed
// from the compose file are kept (orphaned) unless prune_volumes.
// With liveLimits (PATCH), a resources-only change tries a live cgroup
// update first and recreates only when the runtime cannot update live.
// The returned detail names orphaned volumes kept.
func (e *Engine) applyDiff(ctx context.Context, r *run, d Diff, opts UpdateOptions, liveLimits bool) (string, error) {
	// Removals first (services dropped from the compose file).
	for _, ch := range d.Containers {
		if ch.Action != "remove" {
			continue
		}
		if err := e.removeServiceContainer(ctx, r, ch.Service); err != nil {
			return "", err
		}
	}
	// Networks and volumes the new compose file adds, before any
	// container that uses them (Podman would otherwise auto-create an
	// unlabeled volume the agent cannot back up or chown).
	if err := e.createAdded(ctx, r, d); err != nil {
		return "", err
	}
	// Quotas follow the new spec (added volumes, resized limits).
	if err := e.applyVolumeQuotas(ctx, r); err != nil {
		return "", err
	}
	// Creates and recreates in dependency order.
	for _, ch := range d.Containers {
		if ch.Action == "keep" || ch.Action == "remove" {
			continue
		}
		if ch.Action == "recreate" && liveLimits && ch.Reason == "resources" {
			if err := e.tryLiveLimits(ctx, r, ch.Service); err == nil {
				_ = e.deps.Ops.Step(ctx, r.opID, stepApply, apitypes.OpRunning,
					"live limits update for "+ch.Service)
				continue
			}
			_ = e.deps.Ops.Step(ctx, r.opID, stepApply, apitypes.OpRunning,
				"live limits unsupported for "+ch.Service+", recreating")
		}
		if ch.Action == "recreate" {
			deps := e.dependentsOf(r, ch.Service)
			for i := len(deps) - 1; i >= 0; i-- {
				if err := e.stopServiceContainer(ctx, r, deps[i]); err != nil {
					return "", err
				}
			}
			if err := e.removeServiceContainer(ctx, r, ch.Service); err != nil {
				return "", err
			}
		}
		if err := e.createServiceContainer(ctx, r, ch.Service); err != nil {
			return "", err
		}
		if r.willRun {
			if err := e.startServiceContainer(ctx, r, ch.Service); err != nil {
				return "", err
			}
		}
		if ch.Action == "recreate" {
			for _, dep := range e.dependentsOf(r, ch.Service) {
				if err := e.startServiceContainer(ctx, r, dep); err != nil {
					return "", err
				}
			}
		}
	}
	// Orphaned volumes: kept unless prune_volumes=true.
	if opts.PruneVolumes {
		for _, name := range d.Volumes.Removed {
			if err := e.deps.Podman.RemoveVolume(ctx, name, true); err != nil {
				if !errors.Is(err, podman.ErrNotFound) {
					return "", err
				}
			}
		}
		return "", nil
	}
	if len(d.Volumes.Removed) > 0 {
		var names []string
		for _, name := range d.Volumes.Removed {
			names = append(names, volumeBaseName(r.depID, name))
		}
		return "orphaned volumes kept: " + strings.Join(names, ", "), nil
	}
	return "", nil
}

// createAdded creates the plan's networks and volumes listed as added
// in the diff, tolerating ones that already exist.
func (e *Engine) createAdded(ctx context.Context, r *run, d Diff) error {
	added := func(list []string) map[string]bool {
		m := make(map[string]bool, len(list))
		for _, n := range list {
			m[n] = true
		}
		return m
	}
	nets, vols := added(d.Networks.Added), added(d.Volumes.Added)
	for _, n := range r.plan.Networks {
		if !nets[n.Name] {
			continue
		}
		if _, err := e.deps.Podman.CreateNetwork(ctx, n); err != nil && !errors.Is(err, podman.ErrConflict) {
			return err
		}
	}
	if len(vols) > 0 && r.idMap.Size == 0 {
		r.idMap = e.deployIDMap(ctx, r.depID)
	}
	for _, v := range r.plan.Volumes {
		if !vols[v.Name] {
			continue
		}
		info, err := e.deps.Podman.CreateVolume(ctx, v)
		if err != nil {
			if errors.Is(err, podman.ErrConflict) {
				continue
			}
			return err
		}
		if err := chownVolumeData(info.Mountpoint, r.idMap.HostBase); err != nil {
			return fmt.Errorf("chown volume %s to %d: %w", volumeBaseName(r.depID, v.Name), r.idMap.HostBase, err)
		}
	}
	return nil
}

// dependentsOf returns the services that transitively depend on svc,
// in dependency order. The service itself is never included.
func (e *Engine) dependentsOf(r *run, svc string) []string {
	var out []string
	seen := map[string]bool{svc: true}
	queue := []string{}
	for _, cp := range r.plan.Containers {
		for _, dep := range cp.WaitFor {
			if dep.Service == svc {
				queue = append(queue, cp.Service)
			}
		}
	}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
		for _, cp := range r.plan.Containers {
			if cp.Service != name {
				continue
			}
			for _, dep := range cp.WaitFor {
				queue = append(queue, dep.Service)
			}
		}
	}
	return out
}

// removeServiceContainer stops (if running) and removes one service's
// container.
func (e *Engine) removeServiceContainer(ctx context.Context, r *run, service string) error {
	id := r.containerIDs[service]
	if id == "" {
		return nil
	}
	info, err := e.deps.Podman.InspectContainer(ctx, id)
	if err != nil {
		if errors.Is(err, podman.ErrNotFound) {
			delete(r.containerIDs, service)
			return nil
		}
		return err
	}
	if info.State == "running" {
		if err := e.deps.Podman.StopContainer(ctx, id, e.stopTimeoutFor(r, service, 0)); err != nil {
			return err
		}
	}
	if err := e.deps.Podman.RemoveContainer(ctx, id, true); err != nil {
		return err
	}
	delete(r.containerIDs, service)
	return nil
}

// createServiceContainer creates one service's container from the new
// plan.
func (e *Engine) createServiceContainer(ctx context.Context, r *run, service string) error {
	for _, cp := range r.plan.Containers {
		if cp.Service != service {
			continue
		}
		id, err := e.deps.Podman.CreateContainer(ctx, cp.Spec)
		if err != nil {
			return err
		}
		r.containerIDs[service] = id
		return nil
	}
	return fmt.Errorf("engine: no plan container for service %q", service)
}

// startServiceContainer starts one service's container and waits for
// it to be ready.
func (e *Engine) startServiceContainer(ctx context.Context, r *run, service string) error {
	id := r.containerIDs[service]
	if id == "" {
		return nil
	}
	info, err := e.deps.Podman.InspectContainer(ctx, id)
	if err != nil {
		return err
	}
	if info.State == "running" {
		return nil
	}
	if err := e.deps.Podman.StartContainer(ctx, id); err != nil {
		return err
	}
	for _, cp := range r.plan.Containers {
		if cp.Service == service {
			return e.waitReady(ctx, r, cp)
		}
	}
	return nil
}

// stopServiceContainer stops one service's container (no-op when not
// running).
func (e *Engine) stopServiceContainer(ctx context.Context, r *run, service string) error {
	id := r.containerIDs[service]
	if id == "" {
		return nil
	}
	info, err := e.deps.Podman.InspectContainer(ctx, id)
	if err != nil {
		return err
	}
	if info.State != "running" {
		return nil
	}
	return e.deps.Podman.StopContainer(ctx, id, e.stopTimeoutFor(r, service, 0))
}

// finalizeUpdate marks the deployment back to its desired state and
// builds the result deployment object. Host ports added or removed
// emit deployment.ports_changed (guide §15.3).
func (e *Engine) finalizeUpdate(ctx context.Context, r *run, dep state.Deployment, oldPlan *translate.Plan) error {
	final := dep.Desired
	if final == "" {
		final = apitypes.StateStopped
	}
	d := e.buildResult(r, final)
	r.result = resultWithHooks(d, r.hookResults)
	if !samePorts(oldPlan, r.plan) {
		e.emitPortsChanged(ctx, r.depID)
	}
	return e.deps.Store.UpdateDeployment(ctx, r.depID, func(d *state.Deployment) {
		d.State = final
		d.Desired = final
		d.LastErrorJSON = []byte("null")
	})
}

// emitPortsChanged appends the deployment.ports_changed event
// (guide §15.3).
func (e *Engine) emitPortsChanged(ctx context.Context, depID string) {
	if _, err := e.deps.Store.AppendEvent(ctx, state.Event{
		Type:         apitypes.EventDeploymentPortsChanged,
		DeploymentID: depID,
		DataJSON:     []byte("{}"),
	}); err != nil {
		e.deps.Log.Warn("append ports_changed event", "deployment", depID, "err", err)
	}
}

// samePorts reports whether two plans publish the same host ports.
func samePorts(a, b *translate.Plan) bool {
	as := portSet(a)
	bs := portSet(b)
	if len(as) != len(bs) {
		return false
	}
	for k, v := range as {
		if bs[k] != v {
			return false
		}
	}
	return true
}

// portSet maps (service, port, proto) to the host port.
func portSet(p *translate.Plan) map[string]int {
	out := map[string]int{}
	for _, cp := range p.Containers {
		for _, pp := range cp.Spec.Ports {
			out[fmt.Sprintf("%s/%d/%s", cp.Service, pp.ContainerPort, pp.Protocol)] = pp.HostPort
		}
	}
	return out
}

// firewallNeeded reports whether the firewall rules must be re-applied
// after a spec change: containers, networks, published ports or port
// metadata (groups, kind) changed. Hostnames and labels are metadata
// and never touch the firewall (guide §11.5).
func firewallNeeded(d Diff, oldReq, newReq apitypes.DeploymentRequest, oldPlan, newPlan *translate.Plan) bool {
	for _, ch := range d.Containers {
		if ch.Action != "keep" {
			return true
		}
	}
	if len(d.Networks.Added) > 0 || len(d.Networks.Removed) > 0 {
		return true
	}
	if !samePorts(oldPlan, newPlan) {
		return true
	}
	return portMetaChanged(oldReq, newReq)
}

// portMetaChanged reports whether the port metadata (kind, groups)
// changed between two requests.
func portMetaChanged(oldReq, newReq apitypes.DeploymentRequest) bool {
	return !maps.Equal(portMetaMap(oldReq), portMetaMap(newReq))
}

// portMetaMap flattens the port metadata of a request.
func portMetaMap(req apitypes.DeploymentRequest) map[string]string {
	out := map[string]string{}
	for svc, ovr := range req.Services {
		for _, p := range ovr.Ports {
			groups := "default"
			if p.Groups != nil {
				groups = strings.Join(*p.Groups, ",")
			}
			out[fmt.Sprintf("%s/%d/%s", svc, p.ContainerPort, p.Protocol)] = p.Kind + "|" + groups
		}
	}
	return out
}

// failUpdate rolls back to the previous revision: the stored spec is
// restored and the diff is applied in reverse. If the rollback itself
// fails the deployment is marked failed with rollback_failed (the
// guide has no degraded state; see the sprint report).
func (e *Engine) failUpdate(ctx context.Context, r *run, err error) {
	e.deps.Log.Error("update failed", "deployment", r.depID, "err", err)
	ae := apierr.From(err)
	detail := apitypes.ErrorDetail{Code: ae.Code, Message: ae.Message, Details: ae.Details}
	if detail.Details == nil {
		detail.Details = map[string]any{}
	}
	detail.Details["rolled_back"] = true
	rbErr := e.rollbackUpdate(ctx, r)
	if rbErr != nil {
		e.deps.Log.Error("update rollback", "deployment", r.depID, "err", rbErr)
		detail.Details["rollback_failed"] = true
	}
	if err := e.deps.Store.UpdateDeployment(ctx, r.depID, func(d *state.Deployment) {
		d.LastErrorJSON = mustJSON(detail)
		if rbErr != nil {
			d.State = apitypes.StateFailed
			d.Desired = apitypes.StateStopped
		}
	}); err != nil {
		e.deps.Log.Error("mark failed", "deployment", r.depID, "err", err)
	}
	if rbErr != nil {
		e.emitStateChanged(ctx, r.depID, apitypes.StateFailed)
	}
	// The operation error must carry the same details (guide §20:
	// error.details.rolled_back is true on a rolled-back update).
	opErr := apierr.From(err).WithDetails("rolled_back", true)
	if rbErr != nil {
		opErr = opErr.WithDetails("rollback_failed", true)
	}
	if err := e.deps.Ops.FailWithResult(ctx, r.opID, opErr, map[string]any{"rolled_back": true}); err != nil {
		e.deps.Log.Error("ops fail", "op", r.opID, "err", err)
	}
}

// rollbackUpdate restores the previous revision's spec and re-applies
// the diff in reverse (recreate the old containers, remove the new
// ones). Images are not re-pulled: they are still present. A failure
// before the new spec was persisted (validation, admission, image
// pull) or a redeploy (which never persists a spec) only restores the
// containers, from the stored spec.
func (e *Engine) rollbackUpdate(ctx context.Context, r *run) error {
	dep, err := e.deps.Store.GetDeployment(ctx, r.depID)
	if err != nil {
		return err
	}
	var spec apitypes.DeploymentRequest
	if r.revision > 0 {
		prev, err := e.deps.Store.GetRevision(ctx, r.depID, dep.Revision-1)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(prev.SpecJSON, &spec); err != nil {
			return err
		}
		if spec.EnvSecret != nil {
			opened, err := e.decryptAtRest(spec.EnvSecret.Sealed)
			if err != nil {
				return err
			}
			spec.EnvSecret.Sealed = opened
		}
		for i := range spec.RegistryAuth {
			opened, err := e.decryptAtRest(spec.RegistryAuth[i].Sealed)
			if err != nil {
				return err
			}
			spec.RegistryAuth[i].Sealed = opened
		}
		// Restore the stored spec and revision first (desired state).
		if err := e.deps.Store.UpdateDeployment(ctx, r.depID, func(d *state.Deployment) {
			d.SpecJSON = prev.SpecJSON
			d.SpecHash = prev.SpecHash
			d.Revision = prev.Revision
		}); err != nil {
			return err
		}
		if err := e.deps.Store.DeleteRevisionsAfter(ctx, r.depID, prev.Revision); err != nil {
			return err
		}
	} else {
		// Nothing was persisted: the stored spec is already the
		// previous one.
		spec, err = e.loadSpec(ctx, r.depID)
		if err != nil {
			return err
		}
	}
	vars, err := e.envVarsFor(spec, r.depID)
	if err != nil {
		return err
	}
	project, err := compose.Parse(ctx, []byte(spec.Compose), vars, r.depID)
	if err != nil {
		return err
	}
	prevRun := &run{e: e, ctx: ctx, opID: r.opID, depID: r.depID, req: spec, project: project, envVars: vars}
	if err := e.normalizeProject(prevRun); err != nil {
		return err
	}
	prevPlan, err := e.lifecyclePlan(prevRun)
	if err != nil {
		return err
	}
	running, err := e.runningByService(ctx, r.depID)
	if err != nil {
		return err
	}
	// If the update failed before the diff (validation, admission,
	// image pull), nothing was applied: only the spec needs restoring.
	if r.plan == nil {
		return nil
	}
	// Apply the reverse diff: recreate the old containers, remove the
	// new ones. The plan is switched back so the recreated containers
	// get the previous spec.
	back := diffPlans(r.plan, prevPlan, running)
	r.plan = prevPlan
	for _, ch := range back.Containers {
		if ch.Action == "keep" {
			continue
		}
		if ch.Action == "remove" {
			if err := e.removeServiceContainer(ctx, r, ch.Service); err != nil {
				return err
			}
			continue
		}
		if ch.Action == "recreate" {
			if err := e.removeServiceContainer(ctx, r, ch.Service); err != nil {
				return err
			}
		}
		if err := e.createServiceContainer(ctx, r, ch.Service); err != nil {
			return err
		}
		if r.willRun {
			if err := e.startServiceContainer(ctx, r, ch.Service); err != nil {
				return err
			}
		}
	}
	return nil
}
