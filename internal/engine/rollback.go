// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"fmt"
	"strings"
)

// managedLabel is the label every Podman resource the agent creates
// carries; the reconciler finds resources by it, never by memory.
const managedLabel = "scagent.managed"

// deploymentLabel is the label value identifying the owning deployment.
const deploymentLabel = "scagent.deployment"

// rollback removes everything the attempt created: containers (found by
// label, so it is correct even when the run struct is incomplete),
// then the plan's networks, volumes and secrets, then ports and quota.
// Cleanup errors are collected and returned, never fatal.
func (e *Engine) rollback(ctx context.Context, r *run) error {
	var errs []error

	containers, err := e.deps.Podman.ListContainers(ctx, map[string]string{deploymentLabel: r.depID})
	if err != nil {
		errs = append(errs, fmt.Errorf("rollback: list containers: %w", err))
	} else {
		for _, c := range containers {
			if err := e.deps.Podman.RemoveContainer(ctx, c.ID, true); err != nil {
				errs = append(errs, fmt.Errorf("rollback: remove container %s: %w", c.ID, err))
			}
		}
	}

	if r.plan != nil {
		for _, n := range r.plan.Networks {
			if err := e.deps.Podman.RemoveNetwork(ctx, n.Name); err != nil {
				errs = append(errs, fmt.Errorf("rollback: remove network %s: %w", n.Name, err))
			}
		}
		for _, v := range r.plan.Volumes {
			if err := e.deps.Podman.RemoveVolume(ctx, v.Name, true); err != nil {
				errs = append(errs, fmt.Errorf("rollback: remove volume %s: %w", v.Name, err))
			}
		}
		for _, s := range r.plan.Secrets {
			if err := e.deps.Podman.RemoveSecret(ctx, s.Name); err != nil {
				errs = append(errs, fmt.Errorf("rollback: remove secret %s: %w", s.Name, err))
			}
		}
	}

	if err := e.deps.Ports.Release(ctx, r.depID); err != nil {
		errs = append(errs, fmt.Errorf("rollback: release ports: %w", err))
	}
	if err := e.deps.Quota.Release(ctx, r.depID); err != nil {
		errs = append(errs, fmt.Errorf("rollback: release quota: %w", err))
	}
	// A rolled-back create leaves no hook_runs rows: the retry must run
	// the hooks again.
	if err := e.deps.Store.DeleteHookRuns(ctx, r.depID); err != nil {
		errs = append(errs, fmt.Errorf("rollback: delete hook runs: %w", err))
	}
	return errorsJoin(errs)
}

// errorsJoin joins non-nil errors with "; ".
func errorsJoin(errs []error) error {
	var parts []string
	for _, err := range errs {
		if err != nil {
			parts = append(parts, err.Error())
		}
	}
	if len(parts) == 0 {
		return nil
	}
	return fmt.Errorf("%s", strings.Join(parts, "; "))
}
