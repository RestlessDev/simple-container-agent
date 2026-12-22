// SPDX-License-Identifier: Apache-2.0

package reconcile

import (
	"strings"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/compose/translate"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// DesiredState is the desired state from SQLite.
type DesiredState struct {
	Deployments []DesiredDeployment
}

// DesiredDeployment is one deployment's desired state.
type DesiredDeployment struct {
	ID        string
	State     string // creating|running|stopped|partial|failed|deleting|backing_up|restoring
	Desired   string // running|stopped
	SpecHash  string
	CreatedAt time.Time
	UpdatedAt time.Time
	InFlight  bool // per-deployment lock held (task 23); skip this pass
	Services  []DesiredService
}

// DesiredService is one service's desired state.
type DesiredService struct {
	Name        string
	ContainerID string
	Restart     string // no|always|unless-stopped|on-failure
	LastState   string // container state the previous pass (or the engine) stored
	SpecHash    string
}

// Observed is the reality from Podman.
type Observed struct {
	Containers []ObservedContainer
	Networks   []ObservedResource
	Volumes    []ObservedResource
	Secrets    []ObservedResource
}

// ObservedContainer is one container.
type ObservedContainer struct {
	ID        string
	Name      string
	State     string // created|running|paused|exited|stopped|dead
	ExitCode  int
	OOMKilled bool
	StartedAt time.Time
	Labels    map[string]string
}

// ObservedResource is a network, volume or secret.
type ObservedResource struct {
	Name   string
	Labels map[string]string
}

// History is the reconciler's in-memory state. Restart times live only
// here; the crashlooping mark is persisted (restart_history table) so
// it survives agent restarts.
type History struct {
	Restarts     map[string][]time.Time // service key -> restart times
	Crashlooping map[string]bool        // deployment id -> marked
	Orphans      map[string]time.Time   // resource name -> first seen
	OOMEmitted   map[string]bool        // container id -> event emitted
	Resume       map[string]bool        // service key -> was running when the host went down
}

// Action is one repair to apply.
type Action struct {
	Deployment   string
	Service      string
	Kind         string
	Reason       string
	Resource     string // container id or resource name (orphans, OOM)
	ResourceType string // container|network|volume|secret
}

// Action kinds.
const (
	ActionRecreate         = "recreate"
	ActionStart            = "start"
	ActionStop             = "stop"
	ActionFinishDelete     = "finish-delete"
	ActionMarkFailed       = "mark-failed"
	ActionRemoveOrphan     = "remove-orphan"
	ActionEmitOOM          = "emit-oom"
	ActionMarkCrashlooping = "mark-crashlooping"
	ActionResetBackoff     = "reset-backoff"
)

// serviceKey identifies a service in the restart history.
func serviceKey(depID, service string) string { return depID + "/" + service }

// decide is the pure rule engine: it compares desired and observed and
// returns the actions to apply now. It never mutates anything; execute
// applies the actions and updates the history.
func decide(desired DesiredState, observed Observed, now time.Time, hist *History) []Action {
	var actions []Action
	byDep := make(map[string]DesiredDeployment, len(desired.Deployments))
	for _, d := range desired.Deployments {
		byDep[d.ID] = d
	}

	// Deployment-level rules.
	for _, d := range desired.Deployments {
		if d.InFlight {
			continue // mid-operation: reconcile next pass
		}
		switch d.State {
		case apitypes.StateCreating:
			if now.Sub(d.CreatedAt) > staleCreateWindow {
				actions = append(actions, Action{Deployment: d.ID, Kind: ActionMarkFailed, Reason: "creating for more than 10 min with no live operation"})
			}
		case apitypes.StateDeleting:
			actions = append(actions, Action{Deployment: d.ID, Kind: ActionFinishDelete, Reason: "delete interrupted"})
		}
	}

	// Container-level rules.
	for _, c := range observed.Containers {
		depID := c.Labels[translate.LabelDeployment]
		svcName := c.Labels[translate.LabelService]
		if depID == "" || svcName == "" {
			continue
		}
		d, ok := byDep[depID]
		if !ok {
			continue // orphan, handled below
		}
		if d.InFlight {
			continue
		}
		key := serviceKey(depID, svcName)
		svc := findService(d, svcName)

		// OOM event (once per container).
		if c.OOMKilled && !hist.OOMEmitted[c.ID] {
			actions = append(actions, Action{Deployment: depID, Service: svcName, Kind: ActionEmitOOM, Reason: "OOMKilled", Resource: c.ID})
		}

		// Backoff reset: running healthy for 10 min.
		if c.State == "running" && !c.StartedAt.IsZero() && now.Sub(c.StartedAt) >= healthyWindow && len(hist.Restarts[key]) > 0 {
			actions = append(actions, Action{Deployment: depID, Service: svcName, Kind: ActionResetBackoff, Reason: "healthy for 10 min"})
		}

		if d.Desired == apitypes.StateStopped {
			if c.State == "running" {
				actions = append(actions, Action{Deployment: depID, Service: svcName, Kind: ActionStop, Reason: "desired stopped"})
			}
			continue // never restart what the user asked to stop
		}
		if hist.Crashlooping[depID] {
			continue // stop retrying until the CP acts
		}

		// Desired running from here.
		if drifted(c, svc) {
			actions = append(actions, Action{Deployment: depID, Service: svcName, Kind: ActionRecreate, Reason: "spec drift"})
			continue
		}
		switch c.State {
		case "running":
			// healthy: nothing to do
		case "exited", "stopped", "dead":
			if svc == nil || (!hist.Resume[key] && !restartAllowed(svc.Restart, c.ExitCode)) {
				continue
			}
			restarts := recentRestarts(hist.Restarts[key], now)
			if len(restarts) >= maxRestartsInWindow {
				if !hist.Crashlooping[depID] {
					actions = append(actions, Action{Deployment: depID, Service: svcName, Kind: ActionMarkCrashlooping, Reason: "5 restarts in 10 min"})
				}
				continue
			}
			if len(restarts) > 0 && now.Sub(restarts[len(restarts)-1]) < backoffDelay(len(restarts)) {
				continue // backoff not elapsed
			}
			actions = append(actions, Action{Deployment: depID, Service: svcName, Kind: ActionStart, Reason: "exited, restart policy allows"})
		}
	}

	// Missing containers: desired running, no observed container.
	for _, d := range desired.Deployments {
		if d.InFlight || d.Desired != apitypes.StateRunning || hist.Crashlooping[d.ID] {
			continue
		}
		for _, svc := range d.Services {
			if !hasContainer(observed.Containers, d.ID, svc.Name) {
				actions = append(actions, Action{Deployment: d.ID, Service: svc.Name, Kind: ActionRecreate, Reason: "container missing"})
			}
		}
	}

	// Orphans: managed resources whose deployment no longer exists.
	// First sight is recorded (no action); the second pass removes.
	for _, res := range observed.Networks {
		orphanAction(res, byDep, hist, "network", &actions)
	}
	for _, res := range observed.Volumes {
		orphanAction(res, byDep, hist, "volume", &actions)
	}
	for _, res := range observed.Secrets {
		orphanAction(res, byDep, hist, "secret", &actions)
	}
	for _, c := range observed.Containers {
		depID := c.Labels[translate.LabelDeployment]
		if depID == "" {
			continue
		}
		if _, ok := byDep[depID]; !ok {
			if _, seen := hist.Orphans[c.ID]; seen {
				actions = append(actions, Action{Deployment: depID, Kind: ActionRemoveOrphan, Reason: "orphan container", Resource: c.ID, ResourceType: "container"})
			}
		}
	}
	return actions
}

// orphanAction appends a remove-orphan action for res when it carries
// the managed label, its deployment does not exist, and it was seen in
// a previous pass.
func orphanAction(res ObservedResource, byDep map[string]DesiredDeployment, hist *History, kind string, actions *[]Action) {
	if res.Labels[translate.LabelManaged] != "true" {
		return
	}
	depID := res.Labels[translate.LabelDeployment]
	if depID == "" {
		return // never touch unlabelled resources
	}
	if _, ok := byDep[depID]; ok {
		return
	}
	if _, seen := hist.Orphans[res.Name]; seen {
		*actions = append(*actions, Action{Deployment: depID, Kind: ActionRemoveOrphan, Reason: "orphan " + kind, Resource: res.Name, ResourceType: kind})
	}
}

// drifted reports whether the container's spec-hash label differs from
// the stored plan hash.
func drifted(c ObservedContainer, svc *DesiredService) bool {
	if svc == nil {
		return false
	}
	label := c.Labels[translate.LabelSpecHash]
	return label != "" && label != svc.SpecHash
}

// restartAllowed reports whether the restart policy permits a restart
// of a container that exited with exitCode.
func restartAllowed(policy string, exitCode int) bool {
	switch {
	case policy == "" || policy == "no":
		return false
	case policy == "always" || policy == "unless-stopped":
		return true
	case strings.HasPrefix(policy, "on-failure"):
		return exitCode != 0
	}
	return false
}

// interrupted reports whether a host restart stopped the container: it was
// running when last seen, has not started since the boot, and is not
// running now. It must come back whatever its restart policy, which is
// about the service's own exits. A job that had finished before the
// restart was last seen exited, so it stays finished.
func interrupted(c ObservedContainer, svc *DesiredService, boot time.Time) bool {
	return !boot.IsZero() && svc != nil && svc.LastState == "running" &&
		c.State != "running" && c.StartedAt.Before(boot)
}

// down reports whether a service that should be running is not. A
// service whose policy lets it end is done, not down, once it exits 0.
func down(d DesiredDeployment, svc DesiredService, c *ObservedContainer, resume bool) bool {
	if d.Desired != apitypes.StateRunning || d.State != apitypes.StateRunning || d.InFlight {
		return false
	}
	if c == nil {
		return true
	}
	switch c.State {
	case "exited", "stopped", "dead":
		return resume || c.ExitCode != 0 || restartAllowed(svc.Restart, 0)
	}
	return false
}

// findService returns the desired service of a deployment, or nil.
func findService(d DesiredDeployment, name string) *DesiredService {
	for i := range d.Services {
		if d.Services[i].Name == name {
			return &d.Services[i]
		}
	}
	return nil
}

// hasContainer reports whether an observed container carries the
// deployment and service labels.
func hasContainer(containers []ObservedContainer, depID, svc string) bool {
	for _, c := range containers {
		if c.Labels[translate.LabelDeployment] == depID && c.Labels[translate.LabelService] == svc {
			return true
		}
	}
	return false
}
