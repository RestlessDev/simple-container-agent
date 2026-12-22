// SPDX-License-Identifier: Apache-2.0

package deployments

import (
	"encoding/json"

	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// toDeployment maps the stored rows onto the full deployment object
// (guide §11.1 response). Env values are redacted to "***" here, so no
// handler can leak them; sealed inputs and registry credentials are
// omitted entirely. Container health/exit details are not cached in
// state: the StateReader implementation overlays them from Podman when
// refresh is true.
func toDeployment(d state.Deployment, services []state.Service, ports []state.PortRow, spec apitypes.DeploymentRequest, hostIP string) apitypes.Deployment {
	out := apitypes.Deployment{
		DeploymentID: d.ID,
		State:        d.State,
		Revision:     d.Revision,
		Services:     serviceStatuses(services),
		ServicesDown: servicesDown(services),
		Ports:        portMappings(ports, hostIP),
		Hostnames:    hostnamesOf(d.HostnamesJSON),
		Resources:    spec.Resources,
		PostDeploy:   postDeployResults(spec.PostDeploy),
		Env:          apitypes.RedactEnv(spec.Env),
		Labels:       spec.Labels,
		LastError:    lastErrorOf(d.LastErrorJSON),
		CreatedAt:    d.CreatedAt,
		UpdatedAt:    d.UpdatedAt,
	}
	if spec.Resources != nil && spec.Resources.DiskQuotaBytes != nil {
		out.Disk = &apitypes.DiskUsage{QuotaBytes: *spec.Resources.DiskQuotaBytes}
	}
	if spec.Backup != nil {
		out.Backup = &apitypes.BackupStatus{
			Target:   spec.Backup.Target,
			Schedule: spec.Backup.Schedule,
		}
	}
	if len(out.Env) == 0 {
		out.Env = nil
	}
	if len(out.Labels) == 0 {
		out.Labels = nil
	}
	return out
}

// toSummary maps the stored rows onto one GET /deployments item
// (guide §11.3): the agent's last observed state, cheap to serve.
func toSummary(d state.Deployment, services []state.Service, ports []state.PortRow, hostIP string) apitypes.DeploymentSummary {
	out := apitypes.DeploymentSummary{
		DeploymentID: d.ID,
		State:        d.State,
		Revision:     d.Revision,
		Services:     map[string]string{},
		ServicesDown: servicesDown(services),
		Ports:        portMappings(ports, hostIP),
		Hostnames:    hostnamesOf(d.HostnamesJSON),
		Labels:       labelsOf(d.LabelsJSON),
		UpdatedAt:    d.UpdatedAt,
	}
	for _, svc := range services {
		out.Services[svc.Name] = svc.State
	}
	if len(out.Labels) == 0 {
		out.Labels = nil
	}
	return out
}

// servicesDown names the services that should be running and are not.
func servicesDown(services []state.Service) []string {
	var out []string
	for _, svc := range services {
		if svc.Down {
			out = append(out, svc.Name)
		}
	}
	return out
}

// serviceStatuses maps the cached service rows onto the response shape.
func serviceStatuses(services []state.Service) map[string]apitypes.ServiceStatus {
	out := make(map[string]apitypes.ServiceStatus, len(services))
	for _, svc := range services {
		out[svc.Name] = apitypes.ServiceStatus{
			State:        svc.State,
			ContainerID:  svc.ContainerID,
			Image:        svc.ImageRef,
			ImageDigest:  svc.ImageDigest,
			RestartCount: svc.RestartCount,
		}
	}
	return out
}

// portMappings maps the port rows onto the response shape, annotated
// with the overlay metadata (kind, hostnames, groups).
func portMappings(ports []state.PortRow, hostIP string) []apitypes.PortMapping {
	out := make([]apitypes.PortMapping, 0, len(ports))
	for _, p := range ports {
		groups := []string{"default"}
		if g := groupsOf(p.GroupsJSON); len(g) > 0 {
			groups = g
		}
		out = append(out, apitypes.PortMapping{
			Service:       p.Service,
			ContainerPort: p.ContainerPort,
			Protocol:      p.Protocol,
			Kind:          p.Kind,
			HostIP:        hostIP,
			HostPort:      p.HostPort,
			Hostnames:     hostnamesOf(p.HostnamesJSON),
			Groups:        groups,
		})
	}
	return out
}

// postDeployResults maps the spec's post-deploy steps onto the response
// shape. State does not record hook outcomes (only that a hook ran), so
// the status is pending until the reconciler (task 31) or a live
// operation reports otherwise.
func postDeployResults(steps []apitypes.PostDeployStep) []apitypes.PostDeployResult {
	if len(steps) == 0 {
		return nil
	}
	out := make([]apitypes.PostDeployResult, 0, len(steps))
	for _, s := range steps {
		out = append(out, apitypes.PostDeployResult{Service: s.Service, Status: "pending"})
	}
	return out
}

// hostnamesOf decodes a hostnames_json column (defaults to []).
func hostnamesOf(b []byte) []string {
	var out []string
	if len(b) > 0 && json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out
}

// labelsOf decodes a labels_json column (defaults to {}).
func labelsOf(b []byte) map[string]string {
	var out map[string]string
	if len(b) > 0 && json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out
}

// groupsOf decodes a groups_json column (defaults to ["default"]).
func groupsOf(b []byte) []string {
	var out []string
	if len(b) > 0 && json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out
}

// lastErrorOf decodes the last_error column; "null" (the default) maps
// to an explicit null in the response.
func lastErrorOf(b []byte) *apitypes.ErrorDetail {
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	var ed apitypes.ErrorDetail
	if json.Unmarshal(b, &ed) != nil {
		return nil
	}
	return &ed
}
