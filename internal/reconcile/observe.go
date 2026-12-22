// SPDX-License-Identifier: Apache-2.0

package reconcile

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/RestlessDev/simple-container-agent/internal/compose"
	"github.com/RestlessDev/simple-container-agent/internal/compose/translate"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// observe loads the desired state from SQLite and the observed state
// from Podman with one list call per resource kindcars. Deployments
// whose per-deployment lock is held are skipped (reconciled next pass).
func (r *Reconciler) observe(ctx context.Context) (DesiredState, Observed, error) {
	desired, err := r.observeDesired(ctx)
	if err != nil {
		return DesiredState{}, Observed{}, err
	}
	observed, err := r.observeReality(ctx)
	if err != nil {
		return DesiredState{}, Observed{}, err
	}
	return desired, observed, nil
}

// observeDesired loads deployments, their services and restart
// policies from the store.
func (r *Reconciler) observeDesired(ctx context.Context) (DesiredState, error) {
	deps, err := r.deps.Store.ListDeployments(ctx, state.DeploymentFilter{})
	if err != nil {
		return DesiredState{}, fmt.Errorf("reconcile: list deployments: %w", err)
	}
	out := DesiredState{Deployments: make([]DesiredDeployment, 0, len(deps))}
	for _, dep := range deps {
		d := DesiredDeployment{
			ID:        dep.ID,
			State:     dep.State,
			Desired:   dep.Desired,
			SpecHash:  dep.SpecHash,
			CreatedAt: dep.CreatedAt,
			UpdatedAt: dep.UpdatedAt,
		}
		// mid-operation (engine lock held): keep the deployment in the
		// desired set so its live resources are NOT mistaken for orphans
		// and removed, but mark it in-flight so no action rules fire on
		// it this pass.
		if r.deps.Engine.Locked(dep.ID) {
			d.InFlight = true
		}
		services, err := r.deps.Store.ListServices(ctx, dep.ID)
		if err != nil {
			return DesiredState{}, fmt.Errorf("reconcile: list services of %s: %w", dep.ID, err)
		}
		restarts := restartPolicies(dep.SpecJSON)
		for _, svc := range services {
			d.Services = append(d.Services, DesiredService{
				Name:        svc.Name,
				ContainerID: svc.ContainerID,
				Restart:     restarts[svc.Name],
				LastState:   svc.State,
				SpecHash:    svc.SpecHash,
			})
		}
		out.Deployments = append(out.Deployments, d)
	}
	return out, nil
}

// observeReality lists the managed containers and every network,
// volume and secret.
func (r *Reconciler) observeReality(ctx context.Context) (Observed, error) {
	containers, err := r.deps.Podman.ListContainers(ctx, map[string]string{translate.LabelManaged: "true"})
	if err != nil {
		return Observed{}, fmt.Errorf("reconcile: list containers: %w", err)
	}
	networks, err := r.deps.Podman.ListNetworks(ctx)
	if err != nil {
		return Observed{}, fmt.Errorf("reconcile: list networks: %w", err)
	}
	volumes, err := r.deps.Podman.ListVolumes(ctx)
	if err != nil {
		return Observed{}, fmt.Errorf("reconcile: list volumes: %w", err)
	}
	secrets, err := r.deps.Podman.ListSecrets(ctx)
	if err != nil {
		return Observed{}, fmt.Errorf("reconcile: list secrets: %w", err)
	}
	out := Observed{
		Containers: make([]ObservedContainer, 0, len(containers)),
		Networks:   make([]ObservedResource, 0, len(networks)),
		Volumes:    make([]ObservedResource, 0, len(volumes)),
		Secrets:    make([]ObservedResource, 0, len(secrets)),
	}
	for _, c := range containers {
		out.Containers = append(out.Containers, ObservedContainer{
			ID:        c.ID,
			Name:      c.Name,
			State:     c.State,
			ExitCode:  c.ExitCode,
			OOMKilled: c.OOMKilled,
			StartedAt: c.StartedAt,
			Labels:    c.Labels,
		})
	}
	for _, n := range networks {
		out.Networks = append(out.Networks, ObservedResource{Name: n.Name, Labels: n.Labels})
	}
	for _, v := range volumes {
		out.Volumes = append(out.Volumes, ObservedResource{Name: v.Name, Labels: v.Labels})
	}
	for _, s := range secrets {
		out.Secrets = append(out.Secrets, ObservedResource{Name: s.Name, Labels: map[string]string{}})
	}
	return out, nil
}

// restartPolicies parses the stored spec's compose and returns the
// restart policy per service. Best-effort: on any parse error it
// returns nil (services default to "no", i.e. never auto-restart).
func restartPolicies(specJSON []byte) map[string]string {
	var req apitypes.DeploymentRequest
	if err := json.Unmarshal(specJSON, &req); err != nil {
		return nil
	}
	project, err := compose.Parse(context.Background(), []byte(req.Compose), req.Env, "reconcile")
	if err != nil {
		return nil
	}
	out := make(map[string]string, len(project.Services))
	for _, s := range project.Services {
		out[s.Name] = s.Restart
	}
	return out
}
