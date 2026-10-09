// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver/deployments"
	"github.com/RestlessDev/simple-container-agent/internal/compose"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// deploymentState implements deployments.StateReader (guide §11.1,
// §11.3): list from the state store (never refreshes from Podman),
// get with an optional Podman overlay.
type deploymentState struct {
	st  *state.Store
	pod podman.Client
	clk sys.Clock
}

// List returns the deployment summaries, filtered and paginated.
func (s deploymentState) List(ctx context.Context, f deployments.ListFilter) ([]apitypes.DeploymentSummary, string, error) {
	deps, err := s.st.ListDeployments(ctx, state.DeploymentFilter{State: f.State, Desired: f.State})
	if err != nil {
		return nil, "", err
	}
	sort.Slice(deps, func(i, j int) bool { return deps[i].ID < deps[j].ID })
	var out []apitypes.DeploymentSummary
	for _, d := range deps {
		sum, err := s.summary(ctx, d)
		if err != nil {
			return nil, "", err
		}
		if !matchLabels(sum.Labels, f.Labels) {
			continue
		}
		if f.Hostname != "" && !contains(sum.Hostnames, f.Hostname) {
			continue
		}
		out = append(out, sum)
	}
	// Cursor pagination: the cursor is the last deployment_id.
	start := 0
	if f.Cursor != "" {
		for i, sum := range out {
			if sum.DeploymentID == f.Cursor {
				start = i + 1
				break
			}
		}
	}
	if f.Limit > 0 && start+f.Limit < len(out) {
		next := out[start+f.Limit-1].DeploymentID
		return out[start : start+f.Limit], next, nil
	}
	return out[start:], "", nil
}

// Get returns one deployment; refresh=true overlays Podman state.
func (s deploymentState) Get(ctx context.Context, id string, refresh bool) (apitypes.Deployment, error) {
	dep, err := s.st.GetDeployment(ctx, id)
	if errors.Is(err, state.ErrNotFound) {
		return apitypes.Deployment{}, apierr.NewCode(apierr.NotFound, "deployment not found").
			WithDetails("deployment_id", id)
	}
	if err != nil {
		return apitypes.Deployment{}, err
	}
	var spec apitypes.DeploymentRequest
	if err := json.Unmarshal(dep.SpecJSON, &spec); err != nil {
		return apitypes.Deployment{}, err
	}
	alloc, err := s.st.ListPortAllocations(ctx, id)
	if err != nil {
		return apitypes.Deployment{}, err
	}
	hostPort := map[string]int{}
	for _, a := range alloc {
		hostPort[a.Service+"/"+a.Protocol+"/"+strconv.Itoa(a.ContainerPort)] = a.HostPort
	}
	labels := map[string]string{}
	_ = json.Unmarshal(dep.LabelsJSON, &labels)
	hostnames := []string{}
	_ = json.Unmarshal(dep.HostnamesJSON, &hostnames)
	lastErr := (*apitypes.ErrorDetail)(nil)
	if len(dep.LastErrorJSON) > 0 {
		var e apitypes.ErrorDetail
		if err := json.Unmarshal(dep.LastErrorJSON, &e); err == nil {
			lastErr = &e
		}
	}
	out := apitypes.Deployment{
		DeploymentID: dep.ID,
		State:        dep.State,
		Revision:     dep.Revision,
		Services:     map[string]apitypes.ServiceStatus{},
		Hostnames:    hostnames,
		Resources:    spec.Resources,
		Labels:       labels,
		LastError:    lastErr,
		CreatedAt:    dep.CreatedAt,
		UpdatedAt:    dep.UpdatedAt,
	}
	// Environment values are never returned (guide §9.1): names only.
	if len(spec.Env) > 0 {
		out.Env = make(map[string]string, len(spec.Env))
		for k := range spec.Env {
			out.Env[k] = "***"
		}
	}
	if spec.Backup != nil {
		bs := &apitypes.BackupStatus{Target: spec.Backup.Target, Schedule: spec.Backup.Schedule}
		if raw, err := s.st.KVGet(ctx, backupLastBackupKey+dep.ID); err == nil {
			var at time.Time
			if at.UnmarshalText(raw) == nil {
				bs.LastBackupAt = &at
			}
		}
		out.Backup = bs
	}
	svcNames, ports := deriveServicesPorts(ctx, spec, hostPort, s.tunnelIP(ctx))
	for _, svc := range svcNames {
		out.Services[svc] = apitypes.ServiceStatus{State: "stopped"}
	}
	out.Ports = ports
	if refresh {
		s.overlay(ctx, &out)
	}
	return out, nil
}

// tunnelIP returns the tunnel IP for published ports ("" = 0.0.0.0 in
// direct mode).
func (s deploymentState) tunnelIP(ctx context.Context) string {
	rec, ok, err := s.st.GetIdentity(ctx)
	if err != nil || !ok {
		return ""
	}
	return rec.TunnelIP
}

// overlay refreshes the per-service state from Podman.
func (s deploymentState) overlay(ctx context.Context, out *apitypes.Deployment) {
	containers, err := s.pod.ListContainers(ctx, map[string]string{deploymentLabel: out.DeploymentID})
	if err != nil {
		return
	}
	for _, c := range containers {
		svc := c.Labels[serviceLabel]
		if svc == "" {
			continue
		}
		st, ok := out.Services[svc]
		if !ok {
			continue
		}
		st.State = c.State
		st.ContainerID = c.ID
		st.Image = c.Image
		st.Health = c.Health
		st.RestartCount = c.RestartCount
		st.OOMKilled = c.OOMKilled
		if c.State == "exited" || c.State == "dead" {
			code := c.ExitCode
			st.ExitCode = &code
		}
		if !c.StartedAt.IsZero() {
			started := c.StartedAt
			st.StartedAt = &started
		}
		out.Services[svc] = st
	}
}

// summary builds one list item from the persisted state.
func (s deploymentState) summary(ctx context.Context, d state.Deployment) (apitypes.DeploymentSummary, error) {
	var spec apitypes.DeploymentRequest
	if err := json.Unmarshal(d.SpecJSON, &spec); err != nil {
		return apitypes.DeploymentSummary{}, err
	}
	labels := map[string]string{}
	_ = json.Unmarshal(d.LabelsJSON, &labels)
	hostnames := []string{}
	_ = json.Unmarshal(d.HostnamesJSON, &hostnames)
	svcState := "stopped"
	if d.State == "running" {
		svcState = "running"
	}
	alloc, err := s.st.ListPortAllocations(ctx, d.ID)
	if err != nil {
		return apitypes.DeploymentSummary{}, err
	}
	hostPort := map[string]int{}
	for _, a := range alloc {
		hostPort[a.Service+"/"+a.Protocol+"/"+strconv.Itoa(a.ContainerPort)] = a.HostPort
	}
	svcNames, ports := deriveServicesPorts(ctx, spec, hostPort, s.tunnelIP(ctx))
	services := map[string]string{}
	for _, svc := range svcNames {
		services[svc] = svcState
	}
	return apitypes.DeploymentSummary{
		DeploymentID: d.ID,
		State:        d.State,
		Revision:     d.Revision,
		Services:     services,
		Ports:        ports,
		Hostnames:    hostnames,
		Labels:       labels,
		UpdatedAt:    d.UpdatedAt,
	}, nil
}

// deriveServicesPorts enumerates a deployment's services and published
// ports. The stored spec keeps the compose source (spec.Services holds
// only per-service overlays, which are empty for an overlay-free compose
// deploy), so the service/port list is derived from the composed project
// when the overlays don't already describe it. Host ports come from the
// persisted port allocations.
func deriveServicesPorts(ctx context.Context, spec apitypes.DeploymentRequest, hostPort map[string]int, tunnelIP string) ([]string, []apitypes.PortMapping) {
	var svcNames []string
	var ports []apitypes.PortMapping
	seen := map[string]bool{}
	add := func(svc string, containerPort int, proto string) {
		if !seen[svc] {
			seen[svc] = true
			svcNames = append(svcNames, svc)
		}
		if containerPort <= 0 {
			return
		}
		if proto == "" {
			proto = "tcp"
		}
		ports = append(ports, apitypes.PortMapping{
			Service:       svc,
			ContainerPort: containerPort,
			Protocol:      proto,
			Kind:          proto,
			HostIP:        tunnelIP,
			HostPort:      hostPort[svc+"/"+proto+"/"+strconv.Itoa(containerPort)],
		})
	}
	// Prefer explicit overlays when present; otherwise fall back to the
	// compose source so summaries are correct for compose-based deploys.
	hadOverlay := false
	for svc, ovr := range spec.Services {
		if len(ovr.Ports) > 0 {
			hadOverlay = true
		}
		for _, p := range ovr.Ports {
			add(svc, p.ContainerPort, p.Protocol)
		}
	}
	if hadOverlay {
		return svcNames, ports
	}
	if spec.Compose != "" {
		proj, err := compose.Parse(ctx, []byte(spec.Compose), nil, spec.DeploymentID)
		if err == nil {
			for i := range proj.Services {
				svc := &proj.Services[i]
				if len(svc.Ports) == 0 {
					add(svc.Name, 0, "tcp")
					continue
				}
				for _, p := range svc.Ports {
					add(svc.Name, p.Target, p.Protocol)
				}
			}
		}
	}
	return svcNames, ports
}

// matchLabels reports whether every wanted label is present.
func matchLabels(got, want map[string]string) bool {
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

// hostnameIndex implements deployments.HostnameIndex (guide §11.3):
// the full hostname table from the state store.
type hostnameIndex struct{ st *state.Store }

func (h hostnameIndex) tunnelIP(ctx context.Context) string {
	rec, ok, err := h.st.GetIdentity(ctx)
	if err != nil || !ok {
		return ""
	}
	return rec.TunnelIP
}

func (h hostnameIndex) All(ctx context.Context) ([]apitypes.HostnameRow, error) {
	deps, err := h.st.ListDeployments(ctx, state.DeploymentFilter{})
	if err != nil {
		return nil, err
	}
	var rows []apitypes.HostnameRow
	for _, d := range deps {
		var hostnames []string
		if err := json.Unmarshal(d.HostnamesJSON, &hostnames); err != nil {
			continue
		}
		if len(hostnames) == 0 {
			continue
		}
		// Published ports carry the entries: a compose-defined deployment's
		// services live in the ports table, not in spec.Services.
		alloc, err := h.st.ListPortAllocations(ctx, d.ID)
		if err != nil {
			return nil, err
		}
		for _, hn := range hostnames {
			for _, a := range alloc {
				rows = append(rows, apitypes.HostnameRow{
					Hostname:      hn,
					DeploymentID:  d.ID,
					Service:       a.Service,
					ContainerPort: a.ContainerPort,
					Protocol:      a.Protocol,
					HostIP:        h.tunnelIP(ctx),
					HostPort:      a.HostPort,
				})
			}
		}
	}
	return rows, nil
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

// deploymentLabel and serviceLabel are the engine's container labels.
const (
	deploymentLabel = "scagent.deployment"
	serviceLabel    = "scagent.service"
)
