// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/capacity"
	"github.com/RestlessDev/simple-container-agent/internal/compose"
	"github.com/RestlessDev/simple-container-agent/internal/compose/translate"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// envNameRe matches environment variable names (guide §11.1).
var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// requiredVarRe extracts the variable name from compose-go's
// "required variable X is missing a value" interpolation error.
var requiredVarRe = regexp.MustCompile(`required variable (\w+) is missing a value`)

// stepValidate parses and policy-checks the compose. Interpolation
// resolves only from env and the opened env_secret; the agent's own
// environment is never visible.
func (e *Engine) stepValidate(ctx context.Context, r *run) error {
	vars := make(map[string]string, len(r.req.Env))
	for k, v := range r.req.Env {
		vars[k] = v
	}
	if r.req.EnvSecret != nil {
		plain, err := e.openEnvSecret(r)
		if err != nil {
			return err
		}
		for name, val := range plain {
			if !envNameRe.MatchString(name) {
				return apierr.NewCode(apierr.InvalidRequest,
					fmt.Sprintf("invalid env_secret name %q", name)).
					WithDetails("parameter", "env_secret."+name)
			}
			vars[name] = val
		}
		r.envSecretPlain = plain
	}
	if err := e.openRegistryAuth(r); err != nil {
		return err
	}
	if err := validateRequest(r.req); err != nil {
		return err
	}
	project, err := compose.Parse(ctx, []byte(r.req.Compose), vars, r.depID)
	if err != nil {
		return e.interpolationError(err, r.req.Compose)
	}
	if vs := e.policyViolations(ctx, r.req, project); len(vs) > 0 {
		return compose.ToAPIError(vs)
	}
	for i, h := range r.req.PostDeploy {
		if !projectHasService(project, h.Service) {
			return apierr.NewCode(apierr.InvalidRequest,
				"unknown post_deploy service").
				WithDetails("parameter", fmt.Sprintf("post_deploy[%d].service", i))
		}
	}
	r.project = project
	r.envVars = vars
	return nil
}

// validateRequest runs the apitypes request validation and converts the
// first problem to a canonical invalid_request with details.parameter.
func validateRequest(req apitypes.DeploymentRequest) error {
	if err := req.Validate(); err != nil {
		var ve *apitypes.ValidationError
		if errors.As(err, &ve) && len(ve.Fields) > 0 {
			return apierr.NewCode(apierr.InvalidRequest, ve.Fields[0].Msg).
				WithDetails("parameter", ve.Fields[0].Path)
		}
		return err
	}
	return nil
}

// projectHasService reports whether the parsed project has the service.
func projectHasService(p *compose.Project, name string) bool {
	for _, s := range p.Services {
		if s.Name == name {
			return true
		}
	}
	return false
}

// interpolationError adds details.line to an invalid_compose error for
// an unset ${VAR:?} (compose-go's message carries no line number).
func (e *Engine) interpolationError(err error, yaml string) error {
	var ae *apierr.Error
	if !errors.As(err, &ae) {
		return err
	}
	m := requiredVarRe.FindStringSubmatch(ae.Message)
	if len(m) != 2 {
		return ae
	}
	if line := lineOf(yaml, "${"+m[1]+":?"); line > 0 {
		ae = ae.WithDetails("line", line)
	}
	return ae
}

// lineOf returns the 1-based line of the first occurrence of needle.
func lineOf(s, needle string) int {
	idx := strings.Index(s, needle)
	if idx < 0 {
		return 0
	}
	return strings.Count(s[:idx], "\n") + 1
}

// stepAdmit computes the demand and checks capacity. Nothing is
// persisted; the check runs in its own transaction.
func (e *Engine) stepAdmit(ctx context.Context, r *run) error {
	if err := e.normalizeProject(r); err != nil {
		return err
	}
	plan, err := e.demandPlan(r)
	if err != nil {
		return err
	}
	demand, err := capacity.DemandOf(r.req, plan, 0, e.capacityCfg())
	if err != nil {
		return err
	}
	r.demand = demand
	return e.deps.Cap.CheckAdmit(ctx, r.depID, demand, r.willRun)
}

// stepPersist allocates host ports and writes the desired state row
// (status creating, full normalized spec with secrets at-rest
// encrypted, allocated idmap index) before any side effect, so the
// reconciler can finish or clean up after a crash. The deployment row
// is written first: port_allocations rows reference it (FK).
func (e *Engine) stepPersist(ctx context.Context, r *run) error {
	spec := r.req
	if err := e.atRestSeal(&spec); err != nil {
		return err
	}
	specJSON, err := json.Marshal(spec)
	if err != nil {
		return err
	}
	desired := apitypes.StateStopped
	if r.willRun {
		desired = apitypes.StateRunning
	}
	if err := e.deps.Store.CreateDeployment(ctx, state.Deployment{
		ID: r.depID, State: apitypes.StateCreating, Desired: desired,
		SpecJSON: specJSON, SpecHash: r.specHash, IDMapIndex: -1, IDMapBlocks: e.idmapBlocksFor(r.req),
		HostnamesJSON: mustJSON(spec.Hostnames),
	}); err != nil {
		return errIDMap(err)
	}
	// The store allocates the idmap index; the plan steps translate the
	// deployment's userns map into every container spec (A1).
	if dep, err := e.deps.Store.GetDeployment(ctx, r.depID); err == nil {
		r.idMap = IDMapFor(dep)
	}
	allocs, err := e.deps.Ports.Allocate(ctx, r.depID, portRequests(r.project))
	if err != nil {
		return err
	}
	r.ports = make(map[translate.PortKey]int, len(allocs))
	for k, hp := range allocs {
		r.ports[translate.PortKey{Service: k.Service, Port: k.ContainerPort, Proto: k.Protocol}] = hp
	}
	return nil
}

// stepResolveImages pulls each distinct image once with the matching
// registry auth and pins the digest for translate. The images are held
// until the operation ends (releaseImages).
func (e *Engine) stepResolveImages(ctx context.Context, r *run) error {
	pulled := map[string]string{} // ref -> digest
	resolved := make(map[string]string, len(r.project.Services))
	for _, svc := range r.project.Services {
		ref := svc.Image
		digest, ok := pulled[ref]
		if !ok {
			r.imageReleases = append(r.imageReleases, e.images.hold(ref))
			auth := e.authFor(r, ref)
			d, err := e.deps.Podman.PullImage(ctx, ref, auth)
			if err != nil {
				return apierr.NewCode(apierr.ImagePullFailed,
					"image pull failed").
					WithDetails("image", ref)
			}
			digest = d
			pulled[ref] = d
			_ = e.deps.Ops.Step(ctx, r.opID, stepResolveImages, apitypes.OpRunning, "pulling "+ref)
		}
		resolved[svc.Name] = pinDigest(ref, digest)
	}
	r.resolvedImages = resolved
	return nil
}

// stepSecrets creates the Podman secrets the plan references, from the
// opened env_secret plaintext.
func (e *Engine) stepSecrets(ctx context.Context, r *run) error {
	plan, err := e.realPlan(r)
	if err != nil {
		return err
	}
	r.plan = plan
	for _, sec := range plan.Secrets {
		value := r.envSecretPlain[secretBaseName(r.depID, sec.Name)]
		if err := e.deps.Podman.CreateSecret(ctx, sec.Name, []byte(value)); err != nil {
			return err
		}
	}
	return nil
}

// stepNetworks creates the plan's networks.
func (e *Engine) stepNetworks(ctx context.Context, r *run) error {
	for _, n := range r.plan.Networks {
		if _, err := e.deps.Podman.CreateNetwork(ctx, n); err != nil {
			return err
		}
	}
	return nil
}

// stepEnsureNetworks creates any plan networks that do not already exist
// (idempotent). Unlike stepNetworks it tolerates ErrConflict, so a start
// or restart after a container/network teardown can re-establish the
// deployment's network before containers are recreated.
func (e *Engine) stepEnsureNetworks(ctx context.Context, r *run) error {
	for _, n := range r.plan.Networks {
		if _, err := e.deps.Podman.CreateNetwork(ctx, n); err != nil {
			if !errors.Is(err, podman.ErrConflict) {
				return err
			}
		}
	}
	return nil
}

// stepVolumes creates the plan's volumes.
func (e *Engine) stepVolumes(ctx context.Context, r *run) error {
	for _, v := range r.plan.Volumes {
		info, err := e.deps.Podman.CreateVolume(ctx, v)
		if err != nil {
			return err
		}
		// Give the backing dir to the deployment's userns base so the
		// container's root can write into the volume (A1, task 22).
		if err := chownVolumeData(info.Mountpoint, r.idMap.HostBase); err != nil {
			return fmt.Errorf("chown volume %s to %d: %w", volumeBaseName(r.depID, v.Name), r.idMap.HostBase, err)
		}
	}
	return nil
}

// stepQuota applies the per-service layer quotas and per-volume quotas.
func (e *Engine) stepQuota(ctx context.Context, r *run) error {
	for _, svc := range r.project.Services {
		if q, ok := layerQuota(r.req, svc.Name); ok {
			if err := e.deps.Quota.EnsureLayerQuota(ctx, r.depID, svc.Name, q); err != nil {
				return err
			}
		}
	}
	return e.applyVolumeQuotas(ctx, r)
}

// applyVolumeQuotas limits the deployment's volume directories, at the
// mountpoints Podman reports: a volume with volumes.<name>.quota_bytes
// gets its own limit; the others share resources.disk_quota_bytes.
// Idempotent, so update re-runs it to resize.
func (e *Engine) applyVolumeQuotas(ctx context.Context, r *run) error {
	stack := int64(0)
	if r.req.Resources != nil && r.req.Resources.DiskQuotaBytes != nil {
		stack = *r.req.Resources.DiskQuotaBytes
	}
	if stack <= 0 && len(r.req.Volumes) == 0 {
		return nil
	}
	mounts, err := e.VolumeMounts(ctx, r.depID)
	if err != nil {
		return err
	}
	for _, v := range r.plan.Volumes {
		name := volumeBaseName(r.depID, v.Name)
		dir, ok := mounts[name]
		if !ok || dir == "" {
			continue
		}
		if q, ok := volumeQuota(r.req, name); ok {
			if err := e.deps.Quota.EnsureVolumeQuota(ctx, r.depID, "volume:"+name, dir, q); err != nil {
				return err
			}
			continue
		}
		if stack > 0 {
			if err := e.deps.Quota.EnsureVolumeQuota(ctx, r.depID, "stack", dir, stack); err != nil {
				return err
			}
		}
	}
	return nil
}

// stepContainers creates the plan's containers in start order.
func (e *Engine) stepContainers(ctx context.Context, r *run) error {
	r.containerIDs = make(map[string]string, len(r.plan.Containers))
	for _, cp := range r.plan.Containers {
		id, err := e.deps.Podman.CreateContainer(ctx, cp.Spec)
		if err != nil {
			return err
		}
		r.containerIDs[cp.Service] = id
	}
	return nil
}

// stepFirewall applies the firewall model after containers exist (so
// subnets are known) and before start (so there is no window of open
// ports). A failure fails the deployment (fail closed).
func (e *Engine) stepFirewall(ctx context.Context, r *run) error {
	return e.deps.Firewall.Apply(ctx)
}

// stepStart starts the containers in dependency order and waits for
// each to be ready: healthy when it has a healthcheck, otherwise
// running for readyGraceSec without exit.
func (e *Engine) stepStart(ctx context.Context, r *run) error {
	for _, cp := range r.plan.Containers {
		for _, dep := range cp.WaitFor {
			if err := e.waitForDependency(ctx, r, dep); err != nil {
				return err
			}
		}
		id := r.containerIDs[cp.Service]
		if err := e.deps.Podman.StartContainer(ctx, id); err != nil {
			return err
		}
		if err := e.waitReady(ctx, r, cp); err != nil {
			return err
		}
	}
	return nil
}

// stepHooks runs the post-deploy scripts (guide §11.2) after the stack
// is started, before the operation is marked succeeded. start:false
// creates without starting, so no hooks run.
func (e *Engine) stepHooks(ctx context.Context, r *run) error {
	if !r.willRun {
		return nil
	}
	results, err := e.runHooks(ctx, r, r.req.PostDeploy, TriggerCreate)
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

// stepFinalize marks the deployment running (or stopped for
// start:false) and builds the result deployment object. Hook runs are
// recorded by runHooks as they succeed; a rolled-back create deletes
// them again.
func (e *Engine) stepFinalize(ctx context.Context, r *run) error {
	final := apitypes.StateRunning
	if !r.willRun {
		final = apitypes.StateStopped
	}
	d := e.buildResult(r, final)
	r.result = resultWithHooks(d, r.hookResults)
	if err := e.persistServices(ctx, r); err != nil {
		return err
	}
	return e.deps.Store.UpdateDeployment(ctx, r.depID, func(d *state.Deployment) {
		d.State = final
		d.Desired = final
	})
}

// persistServices writes the services table from the plan (the cached
// last-observed state the reconciler and GET /deployments serve).
func (e *Engine) persistServices(ctx context.Context, r *run) error {
	for _, cp := range r.plan.Containers {
		info, err := e.deps.Podman.InspectContainer(ctx, r.containerIDs[cp.Service])
		if err != nil {
			info = podman.ContainerInfo{}
		}
		svc := state.Service{
			DeploymentID: r.depID,
			Name:         cp.Service,
			ContainerID:  r.containerIDs[cp.Service],
			ImageRef:     originalImage(r, cp.Service),
			ImageDigest:  digestOf(r.resolvedImages[cp.Service]),
			SpecHash:     cp.Spec.Labels[translate.LabelSpecHash],
			State:        info.State,
			RestartCount: info.RestartCount,
		}
		if err := e.deps.Store.UpsertService(ctx, svc); err != nil {
			return err
		}
	}
	return nil
}

// normalizeProject applies the CP overlay to the parsed project: the
// per-service memory and cpu overrides win over compose values (guide
// §11.1). The stack budget is divided among services without an overlay
// memory limit; services without either keep their compose value
// (translate applies the agent default).
func (e *Engine) normalizeProject(r *run) error {
	applyOverlayLimits(r.req, r.project)
	return nil
}

// applyOverlayLimits applies the overlay's memory/cpu limits and the
// stack memory budget to the project's services (see normalizeProject).
func applyOverlayLimits(req apitypes.DeploymentRequest, p *compose.Project) {
	n := 0
	for _, svc := range p.Services {
		if !overlayMemSet(req, svc.Name) {
			n++
		}
	}
	budgetSet := req.Resources != nil && req.Resources.MemoryBytes != nil
	var budget int64
	if budgetSet {
		budget = *req.Resources.MemoryBytes
	}
	for i := range p.Services {
		svc := &p.Services[i]
		if mem, ok := overlayMem(req, svc.Name); ok {
			svc.MemLimit = mem
		} else if budgetSet && budget > 0 {
			svc.MemLimit = budget / int64(n)
		}
		if cpu, ok := overlayCPU(req, svc.Name); ok {
			svc.CPUs = float64(cpu) / 1000
		}
	}
}

// demandPlan builds the plan used for the admission arithmetic: the
// published ports are enumerated (host ports are not needed for the
// count) and images are the original refs (unpinned).
func (e *Engine) demandPlan(r *run) (*translate.Plan, error) {
	portsMap := map[translate.PortKey]int{}
	for _, svc := range r.project.Services {
		for _, pp := range svc.Ports {
			portsMap[translate.PortKey{Service: svc.Name, Port: pp.Target, Proto: pp.Protocol}] = 0
		}
	}
	images := make(map[string]string, len(r.project.Services))
	for _, svc := range r.project.Services {
		images[svc.Name] = svc.Image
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
		Profiles:       profilesFor(r.req),
		Nested:         e.nestedSettings(),

		BuilderAppArmorProfile: e.deps.BuilderAppArmorProfile,
	})
}

// realPlan builds the plan used for the side-effect steps: allocated
// host ports and digest-pinned images.
func (e *Engine) realPlan(r *run) (*translate.Plan, error) {
	idMap := r.idMap
	if idMap.Size == 0 {
		idMap = e.deployIDMap(r.ctx, r.depID)
	}
	return translate.Translate(translate.Input{
		DeploymentID:   r.depID,
		Revision:       1,
		Project:        r.project,
		Ports:          r.ports,
		Limits:         stackDisk(r.req),
		ResolvedImages: r.resolvedImages,
		Defaults:       e.deps.Cfg.Defaults,
		Log:            e.deps.Cfg.Logs,
		IDMap:          idMap,
		Profiles:       profilesFor(r.req),
		Nested:         e.nestedSettings(),

		BuilderAppArmorProfile: e.deps.BuilderAppArmorProfile,
	})
}

// stackDisk is the stack-level disk override (volume size option).
func stackDisk(req apitypes.DeploymentRequest) translate.ResourceOverrides {
	if req.Resources != nil && req.Resources.DiskQuotaBytes != nil {
		return translate.ResourceOverrides{DiskBytes: req.Resources.DiskQuotaBytes}
	}
	return translate.ResourceOverrides{}
}

// capacityCfg maps the agent config onto the capacity ledger config.
func (e *Engine) capacityCfg() capacity.Config {
	c := e.deps.Cfg
	return capacity.Config{
		ReserveMemoryBytes:   int64(c.Limits.ReserveMemory),
		ReserveDiskPercent:   10, // guide §14 default; no config key
		ReserveCPUMillicores: int64(c.Limits.ReserveCPUMillicores),
		OvercommitCPU:        c.Limits.Overcommit.CPU,
		OvercommitMemory:     c.Limits.Overcommit.Memory,
		OvercommitDisk:       c.Limits.Overcommit.Disk,
		MaxDeployments:       c.Limits.MaxDeployments,
		DefaultMemoryBytes:   int64(c.Defaults.ServiceMemory),
		DiskLowPercent:       float64(c.Disk.LowFreePercent),
		DiskCriticalPercent:  float64(c.Disk.CriticalFreePercent),
	}
}

// waitForDependency waits for a depends_on condition of an already
// started service.
func (e *Engine) waitForDependency(ctx context.Context, r *run, dep translate.Dependency) error {
	id, ok := r.containerIDs[dep.Service]
	if !ok {
		return fmt.Errorf("engine: dependency %s has no container", dep.Service)
	}
	switch dep.Condition {
	case "service_started":
		return nil // the start order guarantees it
	case "service_healthy":
		return e.waitHealth(ctx, id, dep.Service)
	case "service_completed_successfully":
		return e.waitExited(ctx, id, dep.Service)
	default:
		return fmt.Errorf("engine: unknown dependency condition %q", dep.Condition)
	}
}

// waitReady waits for a started container to be ready: healthy when it
// has a healthcheck, otherwise running for readyGraceSec without exit.
func (e *Engine) waitReady(ctx context.Context, r *run, cp translate.ContainerPlan) error {
	id := r.containerIDs[cp.Service]
	if cp.Spec.Health != nil {
		return e.waitHealth(ctx, id, cp.Service)
	}
	return e.waitRunningGrace(ctx, id, cp.Service)
}

// waitHealth polls InspectContainer until the container is healthy or
// the start timeout elapses.
func (e *Engine) waitHealth(ctx context.Context, id, service string) error {
	deadline := e.deps.Clock.Now().Add(startTimeoutSec * time.Second)
	ticker := e.deps.Clock.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		info, err := e.deps.Podman.InspectContainer(ctx, id)
		if err != nil {
			return err
		}
		if info.Health == "healthy" {
			return nil
		}
		if info.State == "exited" || info.State == "dead" {
			return fmt.Errorf("engine: service %s exited before becoming healthy", service)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C():
		}
		if !e.deps.Clock.Now().Before(deadline) {
			return fmt.Errorf("engine: service %s not healthy within %ds", service, startTimeoutSec)
		}
	}
}

// waitRunningGrace polls until the container has been running for
// readyGraceSec without exiting.
func (e *Engine) waitRunningGrace(ctx context.Context, id, service string) error {
	deadline := e.deps.Clock.Now().Add(startTimeoutSec * time.Second)
	ticker := e.deps.Clock.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		info, err := e.deps.Podman.InspectContainer(ctx, id)
		if err != nil {
			return err
		}
		if info.State == "running" && !info.StartedAt.IsZero() &&
			e.deps.Clock.Now().Sub(info.StartedAt) >= readyGraceSec*time.Second {
			return nil
		}
		if info.State == "exited" || info.State == "dead" {
			return fmt.Errorf("engine: service %s exited during start", service)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C():
		}
		if !e.deps.Clock.Now().Before(deadline) {
			return fmt.Errorf("engine: service %s not ready within %ds", service, startTimeoutSec)
		}
	}
}

// waitExited waits for a one-shot dependency to exit with code 0.
func (e *Engine) waitExited(ctx context.Context, id, service string) error {
	deadline := e.deps.Clock.Now().Add(startTimeoutSec * time.Second)
	ticker := e.deps.Clock.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		info, err := e.deps.Podman.InspectContainer(ctx, id)
		if err != nil {
			return err
		}
		if info.State == "exited" {
			if info.ExitCode != 0 {
				return fmt.Errorf("engine: dependency %s exited with %d", service, info.ExitCode)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C():
		}
		if !e.deps.Clock.Now().Before(deadline) {
			return fmt.Errorf("engine: dependency %s did not complete within %ds", service, startTimeoutSec)
		}
	}
}

// buildResult assembles the deployment object the operation carries on
// success (guide §11.1 response; env values are "***").
func (e *Engine) buildResult(r *run, state string) apitypes.Deployment {
	now := e.deps.Clock.Now().UTC()
	services := make(map[string]apitypes.ServiceStatus, len(r.plan.Containers))
	for _, cp := range r.plan.Containers {
		info, err := e.deps.Podman.InspectContainer(r.ctx, r.containerIDs[cp.Service])
		if err != nil {
			info = podman.ContainerInfo{}
		}
		st := apitypes.ServiceStatus{
			State:        info.State,
			ContainerID:  r.containerIDs[cp.Service],
			Image:        originalImage(r, cp.Service),
			ImageDigest:  digestOf(r.resolvedImages[cp.Service]),
			Health:       info.Health,
			RestartCount: info.RestartCount,
			OOMKilled:    info.OOMKilled,
		}
		if info.State == "exited" || info.State == "dead" {
			code := info.ExitCode
			st.ExitCode = &code
		}
		if !info.StartedAt.IsZero() {
			started := info.StartedAt
			st.StartedAt = &started
		}
		services[cp.Service] = st
	}

	env := make(map[string]string, len(r.req.Env))
	for k := range r.req.Env {
		env[k] = "***"
	}

	var postDeploy []apitypes.PostDeployResult
	for _, res := range r.hookResults {
		postDeploy = append(postDeploy, res.ToAPI())
	}

	rev := r.revision
	if rev == 0 {
		rev = 1
	}
	return apitypes.Deployment{
		DeploymentID: r.depID,
		State:        state,
		Revision:     rev,
		Services:     services,
		Ports:        e.resultPorts(r),
		Hostnames:    r.req.Hostnames,
		Resources:    r.req.Resources,
		PostDeploy:   postDeploy,
		Env:          env,
		Labels:       r.req.Labels,
		LastError:    nil,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
}

// resultPorts maps the plan's published ports onto the response shape,
// annotated with the overlay metadata (kind, hostnames, groups).
func (e *Engine) resultPorts(r *run) []apitypes.PortMapping {
	var out []apitypes.PortMapping
	for _, cp := range r.plan.Containers {
		for _, p := range cp.Spec.Ports {
			ovr := overlayPort(r.req, cp.Service, p.ContainerPort, p.Protocol)
			groups := []string{"default"}
			if ovr != nil && ovr.Groups != nil {
				groups = *ovr.Groups
			}
			kind := p.Protocol
			if ovr != nil && ovr.Kind != "" {
				kind = ovr.Kind
			}
			var hostnames []string
			if ovr != nil {
				hostnames = ovr.Hostnames
			}
			if len(hostnames) == 0 && kind == "http" {
				hostnames = r.req.Hostnames
			}
			out = append(out, apitypes.PortMapping{
				Service:       cp.Service,
				ContainerPort: p.ContainerPort,
				Protocol:      p.Protocol,
				Kind:          kind,
				HostIP:        p.HostIP,
				HostPort:      p.HostPort,
				Hostnames:     hostnames,
				Groups:        groups,
			})
		}
	}
	return out
}

// overlayPort returns the overlay port metadata matching a published
// port, or nil.
func overlayPort(req apitypes.DeploymentRequest, service string, port int, proto string) *apitypes.PortSpec {
	ovr, ok := req.Services[service]
	if !ok {
		return nil
	}
	for i := range ovr.Ports {
		if ovr.Ports[i].ContainerPort == port && ovr.Ports[i].Protocol == proto {
			return &ovr.Ports[i]
		}
	}
	return nil
}

// originalImage returns the compose image ref of a service (the
// response reports the ref, not the pinned one).
func originalImage(r *run, service string) string {
	for _, svc := range r.project.Services {
		if svc.Name == service {
			return svc.Image
		}
	}
	return ""
}

// digestOf extracts the digest from a pinned ref.
func digestOf(pinned string) string {
	if i := strings.Index(pinned, "@"); i >= 0 {
		return pinned[i+1:]
	}
	return ""
}

// overlayMemSet reports whether the request sets an overlay memory
// limit for the service.
func overlayMemSet(req apitypes.DeploymentRequest, service string) bool {
	_, ok := overlayMem(req, service)
	return ok
}

// overlayMem returns the overlay memory limit of a service, if set.
func overlayMem(req apitypes.DeploymentRequest, service string) (int64, bool) {
	ovr, ok := req.Services[service]
	if !ok || ovr.Resources == nil || ovr.Resources.MemoryBytes == nil {
		return 0, false
	}
	return *ovr.Resources.MemoryBytes, true
}

// overlayCPU returns the overlay cpu_millicores of a service, if set.
func overlayCPU(req apitypes.DeploymentRequest, service string) (int64, bool) {
	ovr, ok := req.Services[service]
	if !ok || ovr.Resources == nil || ovr.Resources.CPUMillicores == nil {
		return 0, false
	}
	return *ovr.Resources.CPUMillicores, true
}

// layerQuota returns the overlay layer quota of a service, if set.
func layerQuota(req apitypes.DeploymentRequest, service string) (int64, bool) {
	ovr, ok := req.Services[service]
	if !ok || ovr.Resources == nil || ovr.Resources.LayerQuotaBytes == nil {
		return 0, false
	}
	return *ovr.Resources.LayerQuotaBytes, true
}

// volumeQuota returns the overlay quota of a named volume, if set.
func volumeQuota(req apitypes.DeploymentRequest, volume string) (int64, bool) {
	ovr, ok := req.Volumes[volume]
	if !ok || ovr.QuotaBytes == nil {
		return 0, false
	}
	return *ovr.QuotaBytes, true
}

// secretBaseName strips the scagent-<dep>- prefix from a secret name.
// Names may contain '-' (db-password), so the prefix is removed rather
// than splitting at the last '-'.
func secretBaseName(depID, name string) string {
	return strings.TrimPrefix(name, "scagent-"+depID+"-")
}

// volumeBaseName strips the scagent-<dep>- prefix from a volume name
// (pg-data stays pg-data).
func volumeBaseName(depID, name string) string {
	return strings.TrimPrefix(name, "scagent-"+depID+"-")
}

// sortedServiceNames returns the project's service names sorted.
func sortedServiceNames(p *compose.Project) []string {
	names := make([]string, 0, len(p.Services))
	for _, s := range p.Services {
		names = append(names, s.Name)
	}
	sort.Strings(names)
	return names
}

// pinDigest returns ref@digest, or ref unchanged when it already
// carries a digest.
func pinDigest(ref, digest string) string {
	if strings.Contains(ref, "@") {
		return ref
	}
	return ref + "@" + digest
}

// authFor returns the registry auth for an image ref, or nil when no
// entry matches (anonymous pull). docker.io and index.docker.io are the
// same registry (guide §11.1).
func (e *Engine) authFor(r *run, ref string) *podman.RegistryAuth {
	host := normalizeRegistry(registryHost(ref))
	plain, ok := r.registryPlain[host]
	if !ok {
		return nil
	}
	var creds struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal(plain, &creds); err != nil {
		return nil
	}
	clear(plain)
	return &podman.RegistryAuth{Server: host, Username: creds.Username, Password: secretString(creds.Password)}
}

// registryHost extracts the registry host of an image reference
// (docker.io when absent).
func registryHost(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndex(ref, ":"); i >= 0 && !strings.Contains(ref[i:], "/") {
		ref = ref[:i]
	}
	first := ref
	if i := strings.Index(ref, "/"); i >= 0 {
		first = ref[:i]
	}
	if strings.ContainsAny(first, ".:") || first == "localhost" {
		return first
	}
	return "docker.io"
}

// normalizeRegistry treats index.docker.io and docker.io as the same.
func normalizeRegistry(host string) string {
	if host == "index.docker.io" {
		return "docker.io"
	}
	return host
}
