// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/compose"
	"github.com/RestlessDev/simple-container-agent/internal/compose/translate"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Patch makes narrow live changes to a deployment (guide §11.5, PATCH).
// Semantics are JSON Merge Patch (RFC 7396): objects merge recursively,
// null deletes a key, arrays replace wholesale, absent keys are
// unchanged. Only the PATCH table is changeable; anything else is 400
// invalid_request (details.parameter = the field, "use PUT"). A patch
// that changes the stored desired spec bumps the revision; one that
// changes nothing does not.
func (e *Engine) Patch(ctx context.Context, id string, p apitypes.DeploymentPatch) (apitypes.Operation, error) {
	if !apitypes.IDPattern.MatchString(id) {
		return apitypes.Operation{}, apierr.NewCode(apierr.InvalidRequest,
			"invalid deployment_id").
			WithDetails("parameter", "deployment_id")
	}
	if err := validatePatchFields(p); err != nil {
		return apitypes.Operation{}, err
	}
	if err := e.requireNoInFlight(ctx, id); err != nil {
		return apitypes.Operation{}, err
	}
	if err := e.requireDeployment(ctx, id); err != nil {
		return apitypes.Operation{}, err
	}
	op, err := e.deps.Ops.Start(ctx, id, apitypes.OpDeploymentPatch, patchSteps...)
	if err != nil {
		return apitypes.Operation{}, err
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.locks.Lock(id)
		defer e.locks.Unlock(id)
		e.runPatch(op.ID, id, p)
	}()
	return op, nil
}

// runPatch executes the patch pipeline on a detached context.
func (e *Engine) runPatch(opID, depID string, p apitypes.DeploymentPatch) {
	ctx, cancel := context.WithCancel(e.baseCtx)
	defer cancel()
	r := &run{e: e, ctx: ctx, opID: opID, depID: depID}
	if err := e.patchPipeline(ctx, r, p); err != nil {
		e.failUpdate(ctx, r, err)
		return
	}
	if err := e.deps.Ops.Succeed(ctx, opID, r.result); err != nil {
		e.deps.Log.Error("ops succeed", "op", opID, "err", err)
	}
}

// patchPipeline merges the patch into the stored spec and converges to
// the merged plan. Resources-only changes try a live cgroup update
// first and recreate only when the runtime cannot update live.
func (e *Engine) patchPipeline(ctx context.Context, r *run, p apitypes.DeploymentPatch) error {
	dep, err := e.deps.Store.GetDeployment(ctx, r.depID)
	if err != nil {
		return err
	}
	oldSpec, err := e.loadSpec(ctx, r.depID)
	if err != nil {
		return err
	}
	merged, err := mergePatch(oldSpec, p)
	if err != nil {
		return err
	}
	// A patch that changes nothing does not bump the revision.
	newHash, err := specHash(merged)
	if err != nil {
		return err
	}
	if newHash == dep.SpecHash {
		e.markNoop(ctx, r, patchSteps)
		return nil
	}
	// Volume quota resize needs an enforcing quota backend (guide
	// §11.5: "where the quota backend supports it"); the XFS backend
	// resizes in place by changing the project's hard limit.
	if ok, _ := e.deps.Quota.Supported(ctx); p.Volumes != nil && !ok {
		var volumes map[string]json.RawMessage
		if err := json.Unmarshal(*p.Volumes, &volumes); err != nil {
			return err
		}
		for name := range volumes {
			return apierr.NewCode(apierr.InvalidRequest,
				"volume quota resize is not supported by this backend").
				WithDetails("parameter", "volumes."+name+".quota_bytes")
		}
	}
	r.req = merged
	r.willRun = dep.Desired == apitypes.StateRunning
	oldPlan, oldSpec, err := e.oldPlan(ctx, r)
	if err != nil {
		return err
	}
	// A patch cannot change images: the new plan reuses the running
	// containers' digest-pinned refs.
	r.resolvedImages = make(map[string]string, len(oldPlan.Containers))
	for _, cp := range oldPlan.Containers {
		r.resolvedImages[cp.Service] = cp.Spec.Image
	}
	running, err := e.runningByService(ctx, r.depID)
	if err != nil {
		return err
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
	if err := e.stepDetail(ctx, r, stepApply, func() (string, error) { return e.applyDiff(ctx, r, diff, UpdateOptions{}, true) }); err != nil {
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

// UpdateHostnames is the shorthand for a hostnames-only patch
// (guide §11.5, PUT /deployments/{id}/hostnames): it updates the
// hostname index only; nothing restarts and the firewall is untouched.
func (e *Engine) UpdateHostnames(ctx context.Context, id string, h apitypes.HostnamesRequest) (apitypes.Operation, error) {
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
	op, err := e.deps.Ops.Start(ctx, id, apitypes.OpDeploymentPatch, patchSteps...)
	if err != nil {
		return apitypes.Operation{}, err
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.locks.Lock(id)
		defer e.locks.Unlock(id)
		e.runHostnames(op.ID, id, h)
	}()
	return op, nil
}

// runHostnames applies the hostnames request as a hostnames-only
// patch.
func (e *Engine) runHostnames(opID, depID string, h apitypes.HostnamesRequest) {
	ctx, cancel := context.WithCancel(e.baseCtx)
	defer cancel()
	r := &run{e: e, ctx: ctx, opID: opID, depID: depID}
	if err := e.hostnamesPipeline(ctx, r, h); err != nil {
		e.failUpdate(ctx, r, err)
		return
	}
	if err := e.deps.Ops.Succeed(ctx, opID, r.result); err != nil {
		e.deps.Log.Error("ops succeed", "op", opID, "err", err)
	}
}

// hostnamesPipeline builds the equivalent hostnames-only patch and
// runs the patch pipeline.
func (e *Engine) hostnamesPipeline(ctx context.Context, r *run, h apitypes.HostnamesRequest) error {
	hostnames, err := json.Marshal(h.Hostnames)
	if err != nil {
		return err
	}
	services := map[string]any{}
	for name, ovr := range h.Services {
		ports := []any{}
		for _, pp := range ovr.Ports {
			hosts, err := json.Marshal(pp.Hostnames)
			if err != nil {
				return err
			}
			ports = append(ports, map[string]any{
				"container_port": pp.ContainerPort,
				"protocol":       pp.Protocol,
				"hostnames":      json.RawMessage(hosts),
			})
		}
		services[name] = map[string]any{"ports": ports}
	}
	servicesRaw, err := json.Marshal(services)
	if err != nil {
		return err
	}
	p := apitypes.DeploymentPatch{
		Hostnames: (*json.RawMessage)(&hostnames),
		Services:  (*json.RawMessage)(&servicesRaw),
	}
	return e.patchPipeline(ctx, r, p)
}

// Redeploy re-pulls the images (all, or one service) and recreates
// only the containers whose image digest changed (guide §11.4).
// Volumes, ports and config are kept; pull:false recreates from local
// images.
func (e *Engine) Redeploy(ctx context.Context, id, service string, pull bool) (apitypes.Operation, error) {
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
	op, err := e.deps.Ops.Start(ctx, id, apitypes.OpDeploymentRedeploy, redeploySteps...)
	if err != nil {
		return apitypes.Operation{}, err
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.locks.Lock(id)
		defer e.locks.Unlock(id)
		e.runRedeploy(op.ID, id, service, pull)
	}()
	return op, nil
}

// runRedeploy executes the redeploy pipeline on a detached context.
func (e *Engine) runRedeploy(opID, depID, service string, pull bool) {
	ctx, cancel := context.WithCancel(e.baseCtx)
	defer cancel()
	r := &run{e: e, ctx: ctx, opID: opID, depID: depID}
	if err := e.redeployPipeline(ctx, r, service, pull); err != nil {
		e.failUpdate(ctx, r, err)
		return
	}
	if err := e.deps.Ops.Succeed(ctx, opID, r.result); err != nil {
		e.deps.Log.Error("ops succeed", "op", opID, "err", err)
	}
}

// redeployPipeline re-pulls the images and recreates the containers
// whose digest changed.
func (e *Engine) redeployPipeline(ctx context.Context, r *run, service string, pull bool) error {
	dep, err := e.deps.Store.GetDeployment(ctx, r.depID)
	if err != nil {
		return err
	}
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
	oldPlan, _, err := e.oldPlan(ctx, r)
	if err != nil {
		return err
	}
	// Redeploy keeps the published ports: the new plan reuses the
	// current allocations.
	allocs, err := e.deps.Ports.ForDeployment(ctx, r.depID)
	if err != nil {
		return err
	}
	r.ports = make(map[translate.PortKey]int, len(allocs))
	for k, hp := range allocs {
		r.ports[translate.PortKey{Service: k.Service, Port: k.ContainerPort, Proto: k.Protocol}] = hp
	}
	running, err := e.runningByService(ctx, r.depID)
	if err != nil {
		return err
	}
	r.willRun = dep.Desired == apitypes.StateRunning
	if err := e.step(ctx, r, stepResolveImages, func() error {
		// Non-target services keep their current digest-pinned refs.
		resolved := make(map[string]string, len(oldPlan.Containers))
		for _, cp := range oldPlan.Containers {
			resolved[cp.Service] = cp.Spec.Image
		}
		pulled := map[string]string{} // ref -> digest
		for _, svc := range r.project.Services {
			if service != "" && svc.Name != service {
				continue
			}
			if pull {
				ref := svc.Image
				d, ok := pulled[ref]
				if !ok {
					auth := e.authFor(r, ref)
					d, err = e.deps.Podman.PullImage(ctx, ref, auth)
					if err != nil {
						return apierr.NewCode(apierr.ImagePullFailed, "image pull failed").
							WithDetails("image", ref)
					}
					pulled[ref] = d
					_ = e.deps.Ops.Step(ctx, r.opID, stepResolveImages, apitypes.OpRunning, "pulling "+ref)
				}
				resolved[svc.Name] = pinDigest(ref, d)
				continue
			}
			// pull:false recreates from local images: resolve the
			// digests from what is already present.
			info, err := e.deps.Podman.InspectImage(ctx, svc.Image)
			if err != nil {
				return err
			}
			resolved[svc.Name] = pinDigest(svc.Image, info.Digest)
		}
		r.resolvedImages = resolved
		return nil
	}); err != nil {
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
	if err := e.stepDetail(ctx, r, stepApply, func() (string, error) { return e.applyDiff(ctx, r, diff, UpdateOptions{}, false) }); err != nil {
		return err
	}
	if err := e.step(ctx, r, stepFirewall, func() error {
		if !firewallNeeded(diff, spec, r.req, oldPlan, r.plan) {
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

// validatePatchFields rejects patch fields outside the PATCH table
// (guide §11.5): services.*.ports[].container_port and friends are 400
// invalid_request with details.parameter = the field path.
func validatePatchFields(p apitypes.DeploymentPatch) error {
	if p.Services != nil {
		var services map[string]json.RawMessage
		if err := json.Unmarshal(*p.Services, &services); err != nil {
			return err
		}
		for name, raw := range services {
			var svc map[string]json.RawMessage
			if err := json.Unmarshal(raw, &svc); err != nil {
				return err
			}
			for k := range svc {
				if k != "resources" && k != "ports" {
					return apierr.NewCode(apierr.InvalidRequest, "field is not patchable, use PUT").
						WithDetails("parameter", "services."+name+"."+k)
				}
			}
			if portsRaw, ok := svc["ports"]; ok {
				var ports []json.RawMessage
				if err := json.Unmarshal(portsRaw, &ports); err != nil {
					return err
				}
				for i, pRaw := range ports {
					var port map[string]json.RawMessage
					if err := json.Unmarshal(pRaw, &port); err != nil {
						return err
					}
					for k := range port {
						// container_port and protocol identify the port
						// to patch; groups and hostnames are the only
						// changeable fields (guide §11.5).
						if k != "groups" && k != "hostnames" && k != "container_port" && k != "protocol" {
							return apierr.NewCode(apierr.InvalidRequest, "field is not patchable, use PUT").
								WithDetails("parameter", fmt.Sprintf("services.%s.ports[%d].%s", name, i, k))
						}
					}
				}
			}
		}
	}
	if p.Volumes != nil {
		var volumes map[string]json.RawMessage
		if err := json.Unmarshal(*p.Volumes, &volumes); err != nil {
			return err
		}
		for name, raw := range volumes {
			var vol map[string]json.RawMessage
			if err := json.Unmarshal(raw, &vol); err != nil {
				return err
			}
			for k := range vol {
				if k != "quota_bytes" {
					return apierr.NewCode(apierr.InvalidRequest, "field is not patchable, use PUT").
						WithDetails("parameter", "volumes."+name+"."+k)
				}
			}
		}
	}
	return nil
}

// mergePatch applies RFC 7396 JSON Merge Patch to the stored spec:
// objects merge recursively, null deletes a key, arrays replace
// wholesale, absent keys are unchanged.
func mergePatch(spec apitypes.DeploymentRequest, p apitypes.DeploymentPatch) (apitypes.DeploymentRequest, error) {
	base, err := json.Marshal(spec)
	if err != nil {
		return spec, err
	}
	patch := map[string]json.RawMessage{}
	if p.Resources != nil {
		patch["resources"] = *p.Resources
	}
	if p.Services != nil {
		patch["services"] = *p.Services
	}
	if p.Hostnames != nil {
		patch["hostnames"] = *p.Hostnames
	}
	if p.Labels != nil {
		patch["labels"] = *p.Labels
	}
	if p.Backup != nil {
		patch["backup"] = *p.Backup
	}
	if p.Volumes != nil {
		patch["volumes"] = *p.Volumes
	}
	if p.Env != nil {
		patch["env"] = *p.Env
	}
	patchJSON, err := json.Marshal(patch)
	if err != nil {
		return spec, err
	}
	merged, err := mergeJSON(base, patchJSON)
	if err != nil {
		return spec, err
	}
	var out apitypes.DeploymentRequest
	if err := json.Unmarshal(merged, &out); err != nil {
		return spec, err
	}
	// Ports are matched by (container_port, protocol); the patch may
	// only change groups/hostnames, so restore the identity fields
	// (kind) that the wholesale array replace dropped.
	for name, svc := range out.Services {
		origSvc, ok := spec.Services[name]
		if !ok {
			continue
		}
		for i := range svc.Ports {
			p := &svc.Ports[i]
			for _, op := range origSvc.Ports {
				if op.ContainerPort == p.ContainerPort && op.Protocol == p.Protocol {
					p.Kind = op.Kind
					break
				}
			}
		}
	}
	return out, nil
}

// mergeJSON is the RFC 7396 merge of target and patch.
func mergeJSON(target, patch []byte) ([]byte, error) {
	var t, p any
	if err := json.Unmarshal(target, &t); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(patch, &p); err != nil {
		return nil, err
	}
	return json.Marshal(mergeValues(t, p))
}

// mergeValues merges patch into target per RFC 7396.
func mergeValues(target, patch any) any {
	if patch == nil {
		return nil
	}
	pm, ok := patch.(map[string]any)
	if !ok {
		return patch
	}
	tm, _ := target.(map[string]any)
	if tm == nil {
		tm = map[string]any{}
	}
	for k, v := range pm {
		if v == nil {
			delete(tm, k)
			continue
		}
		tm[k] = mergeValues(tm[k], v)
	}
	return tm
}

// tryLiveLimits applies the new limits to a running container. It
// fails when the container is not running or the runtime cannot update
// live, so the caller recreates.
func (e *Engine) tryLiveLimits(ctx context.Context, r *run, service string) error {
	id := r.containerIDs[service]
	if id == "" {
		return fmt.Errorf("engine: no container for %s", service)
	}
	info, err := e.deps.Podman.InspectContainer(ctx, id)
	if err != nil {
		return err
	}
	if info.State != "running" {
		return fmt.Errorf("engine: %s is not running", service)
	}
	for _, cp := range r.plan.Containers {
		if cp.Service == service {
			return e.deps.Podman.UpdateLimits(ctx, id, cp.Spec)
		}
	}
	return fmt.Errorf("engine: no plan container for %q", service)
}
