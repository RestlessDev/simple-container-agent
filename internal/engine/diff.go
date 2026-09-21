// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"maps"

	"github.com/RestlessDev/simple-container-agent/code/internal/compose/translate"
	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
)

// Diff is the per-resource difference between two plans (guide §11.5).
type Diff struct {
	Networks, Volumes, Secrets ResourceDiff
	Containers                 []ContainerChange
}

// ResourceDiff lists resources added and removed by name.
type ResourceDiff struct{ Added, Removed []string }

// ContainerChange is one service's fate in a diff.
type ContainerChange struct {
	Service, Action, Reason string // keep|recreate|create|remove
}

// diffPlans compares the old and new plans at container granularity
// via the spec-hash labels (task 18). Unchanged services keep running;
// only services whose configuration changed are recreated, in
// dependency order. Recreating a dependency does not cascade to its
// dependents (their own spec is unchanged). Volumes removed from the
// compose file are reported as orphaned, never deleted by the diff
// (data safety; prune_volumes decides later).
func diffPlans(old, new *translate.Plan, running map[string]podman.ContainerInfo) Diff {
	var d Diff
	d.Networks = diffResources(planNames(old.Networks, func(n podman.NetworkSpec) string { return n.Name }),
		planNames(new.Networks, func(n podman.NetworkSpec) string { return n.Name }))
	d.Volumes = diffResources(planNames(old.Volumes, func(v podman.VolumeSpec) string { return v.Name }),
		planNames(new.Volumes, func(v podman.VolumeSpec) string { return v.Name }))
	d.Secrets = diffResources(planNames(old.Secrets, func(s translate.SecretPlan) string { return s.Name }),
		planNames(new.Secrets, func(s translate.SecretPlan) string { return s.Name }))

	oldBySvc := make(map[string]*translate.ContainerPlan, len(old.Containers))
	for i := range old.Containers {
		oldBySvc[old.Containers[i].Service] = &old.Containers[i]
	}
	newBySvc := make(map[string]*translate.ContainerPlan, len(new.Containers))
	for i := range new.Containers {
		newBySvc[new.Containers[i].Service] = &new.Containers[i]
	}
	// New plan is in dependency order, so the changes are too.
	for _, cp := range new.Containers {
		oldCP, ok := oldBySvc[cp.Service]
		if !ok {
			d.Containers = append(d.Containers, ContainerChange{Service: cp.Service, Action: "create", Reason: "added"})
			continue
		}
		if oldCP.Spec.Labels[translate.LabelSpecHash] != cp.Spec.Labels[translate.LabelSpecHash] {
			d.Containers = append(d.Containers, ContainerChange{
				Service: cp.Service, Action: "recreate", Reason: changeReason(oldCP.Spec, cp.Spec),
			})
			continue
		}
		if _, ok := running[cp.Service]; !ok {
			// The container is gone from Podman; converge to the plan.
			d.Containers = append(d.Containers, ContainerChange{Service: cp.Service, Action: "create", Reason: "missing"})
			continue
		}
		d.Containers = append(d.Containers, ContainerChange{Service: cp.Service, Action: "keep", Reason: "unchanged"})
	}
	for _, cp := range old.Containers {
		if _, ok := newBySvc[cp.Service]; !ok {
			d.Containers = append(d.Containers, ContainerChange{Service: cp.Service, Action: "remove", Reason: "removed"})
		}
	}
	return d
}

// changeReason names the first differing aspect of a container spec,
// for the operation step detail and the patch live-update decision.
func changeReason(old, new podman.ContainerSpec) string {
	if old.Image != new.Image {
		return "image"
	}
	if !maps.Equal(old.Env, new.Env) {
		return "env"
	}
	if old.Limits != new.Limits {
		return "resources"
	}
	return "config"
}

// diffResources compares two name lists.
func diffResources(old, new []string) ResourceDiff {
	oldSet := make(map[string]bool, len(old))
	for _, n := range old {
		oldSet[n] = true
	}
	newSet := make(map[string]bool, len(new))
	for _, n := range new {
		newSet[n] = true
	}
	var d ResourceDiff
	for _, n := range new {
		if !oldSet[n] {
			d.Added = append(d.Added, n)
		}
	}
	for _, n := range old {
		if !newSet[n] {
			d.Removed = append(d.Removed, n)
		}
	}
	return d
}

// planNames extracts the names of a plan resource list.
func planNames[T any](xs []T, name func(T) string) []string {
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		out = append(out, name(x))
	}
	return out
}
