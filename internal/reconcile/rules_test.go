// SPDX-License-Identifier: Apache-2.0

package reconcile

import (
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/compose/translate"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

var (
	now  = time.Date(2026, 9, 20, 15, 0, 0, 0, time.UTC)
	hash = "0123456789abcdef"
)

func runningDep() DesiredDeployment {
	return DesiredDeployment{
		ID:       "app-1",
		State:    apitypes.StateRunning,
		Desired:  apitypes.StateRunning,
		SpecHash: hash,
		Services: []DesiredService{{
			Name:     "web",
			Restart:  "always",
			SpecHash: hash,
		}},
	}
}

func runningContainer() ObservedContainer {
	return ObservedContainer{
		ID:     "c1",
		Name:   "scagent-app-1-web",
		State:  "running",
		Labels: map[string]string{translate.LabelDeployment: "app-1", translate.LabelService: "web", translate.LabelSpecHash: hash},
	}
}

func newHist() *History {
	return &History{
		Restarts:     map[string][]time.Time{},
		Crashlooping: map[string]bool{},
		Orphans:      map[string]time.Time{},
		OOMEmitted:   map[string]bool{},
	}
}

func kinds(actions []Action) []string {
	var out []string
	for _, a := range actions {
		out = append(out, a.Kind)
	}
	return out
}

func hasKind(actions []Action, kind string) bool {
	for _, a := range actions {
		if a.Kind == kind {
			return true
		}
	}
	return false
}

func TestDecide_MissingContainerRecreated(t *testing.T) {
	desired := DesiredState{Deployments: []DesiredDeployment{runningDep()}}
	actions := decide(desired, Observed{}, now, newHist())
	if !hasKind(actions, ActionRecreate) {
		t.Fatalf("missing container not recreated: %v", kinds(actions))
	}
}

func TestDecide_ExitedRunningDesiredStarts(t *testing.T) {
	desired := DesiredState{Deployments: []DesiredDeployment{runningDep()}}
	c := runningContainer()
	c.State = "exited"
	actions := decide(desired, Observed{Containers: []ObservedContainer{c}}, now, newHist())
	if !hasKind(actions, ActionStart) {
		t.Fatalf("exited container not started: %v", kinds(actions))
	}
}

func TestDecide_StoppedDesiredRunningStops(t *testing.T) {
	dep := runningDep()
	dep.Desired = apitypes.StateStopped
	desired := DesiredState{Deployments: []DesiredDeployment{dep}}
	actions := decide(desired, Observed{Containers: []ObservedContainer{runningContainer()}}, now, newHist())
	if !hasKind(actions, ActionStop) {
		t.Fatalf("running container not stopped: %v", kinds(actions))
	}
}

func TestDecide_DriftRecreates(t *testing.T) {
	desired := DesiredState{Deployments: []DesiredDeployment{runningDep()}}
	c := runningContainer()
	c.Labels[translate.LabelSpecHash] = "deadbeef"
	actions := decide(desired, Observed{Containers: []ObservedContainer{c}}, now, newHist())
	if !hasKind(actions, ActionRecreate) {
		t.Fatalf("drifted container not recreated: %v", kinds(actions))
	}
}

func TestDecide_DriftIgnoredMidOperation(t *testing.T) {
	dep := runningDep()
	dep.InFlight = true
	desired := DesiredState{Deployments: []DesiredDeployment{dep}}
	c := runningContainer()
	c.Labels[translate.LabelSpecHash] = "deadbeef"
	actions := decide(desired, Observed{Containers: []ObservedContainer{c}}, now, newHist())
	if len(actions) != 0 {
		t.Fatalf("actions during in-flight operation: %v", kinds(actions))
	}
}

func TestDecide_OrphanNeedsTwoPasses(t *testing.T) {
	desired := DesiredState{}
	orphan := ObservedResource{Name: "scagent-gone-1-net", Labels: map[string]string{
		translate.LabelManaged:    "true",
		translate.LabelDeployment: "gone-1",
	}}
	// First sight: no action.
	hist := newHist()
	actions := decide(desired, Observed{Networks: []ObservedResource{orphan}}, now, hist)
	if hasKind(actions, ActionRemoveOrphan) {
		t.Fatalf("orphan removed on first sight: %v", kinds(actions))
	}
	// Second pass: removed.
	hist.Orphans[orphan.Name] = now
	actions = decide(desired, Observed{Networks: []ObservedResource{orphan}}, now, hist)
	if !hasKind(actions, ActionRemoveOrphan) {
		t.Fatalf("orphan not removed on second pass: %v", kinds(actions))
	}
}

func TestDecide_CrashLoopBackoffSchedule(t *testing.T) {
	desired := DesiredState{Deployments: []DesiredDeployment{runningDep()}}
	hist := newHist()
	key := serviceKey("app-1", "web")
	// Restarts at 1,2,4,8 s ago: the next start waits the doubled delay
	// (1,2,4,8,16 s). The 5th restart marks the deployment crashlooping
	// (TestDecide_CrashLoopLimitMarksCrashlooping), so the schedule is
	// only reachable up to 16 s in practice; the 300 s cap is covered
	// by TestBackoffDelay_Schedule.
	for i, ago := range []time.Duration{1, 2, 4, 8} {
		hist.Restarts[key] = append(hist.Restarts[key], now.Add(-ago*time.Second))
		c := runningContainer()
		c.State = "exited"
		actions := decide(desired, Observed{Containers: []ObservedContainer{c}}, now, hist)
		if hasKind(actions, ActionStart) {
			t.Fatalf("started during backoff at restart %d", i)
		}
		// Elapse the delay: the start becomes due.
		delay := backoffDelay(i + 1)
		actions = decide(desired, Observed{Containers: []ObservedContainer{c}}, now.Add(delay), hist)
		if !hasKind(actions, ActionStart) {
			t.Fatalf("no start after backoff %v at restart %d", delay, i)
		}
	}
}

func TestDecide_CrashLoopLimitMarksCrashlooping(t *testing.T) {
	desired := DesiredState{Deployments: []DesiredDeployment{runningDep()}}
	hist := newHist()
	key := serviceKey("app-1", "web")
	for i := 0; i < maxRestartsInWindow; i++ {
		hist.Restarts[key] = append(hist.Restarts[key], now.Add(-time.Duration(i+1)*time.Second))
	}
	c := runningContainer()
	c.State = "exited"
	actions := decide(desired, Observed{Containers: []ObservedContainer{c}}, now, hist)
	if !hasKind(actions, ActionMarkCrashlooping) {
		t.Fatalf("crashlooping not marked: %v", kinds(actions))
	}
	if hasKind(actions, ActionStart) {
		t.Fatalf("started despite crash loop: %v", kinds(actions))
	}
	// Once marked, no further start attempts.
	hist.Crashlooping["app-1"] = true
	actions = decide(desired, Observed{Containers: []ObservedContainer{c}}, now, hist)
	if hasKind(actions, ActionStart) || hasKind(actions, ActionMarkCrashlooping) {
		t.Fatalf("retried after crashlooping mark: %v", kinds(actions))
	}
}

func TestDecide_BackoffResetsAfterHealthyWindow(t *testing.T) {
	desired := DesiredState{Deployments: []DesiredDeployment{runningDep()}}
	hist := newHist()
	key := serviceKey("app-1", "web")
	hist.Restarts[key] = []time.Time{now.Add(-30 * time.Minute)}
	c := runningContainer()
	c.StartedAt = now.Add(-healthyWindow - time.Minute)
	actions := decide(desired, Observed{Containers: []ObservedContainer{c}}, now, hist)
	if !hasKind(actions, ActionResetBackoff) {
		t.Fatalf("backoff not reset after healthy window: %v", kinds(actions))
	}
}

func TestDecide_UserStoppedNeverRestarted(t *testing.T) {
	dep := runningDep()
	dep.Desired = apitypes.StateStopped
	desired := DesiredState{Deployments: []DesiredDeployment{dep}}
	c := runningContainer()
	c.State = "exited"
	actions := decide(desired, Observed{Containers: []ObservedContainer{c}}, now, newHist())
	if hasKind(actions, ActionStart) {
		t.Fatalf("restarted a user-stopped deployment: %v", kinds(actions))
	}
}

func TestDecide_OOMEmitsEvent(t *testing.T) {
	desired := DesiredState{Deployments: []DesiredDeployment{runningDep()}}
	c := runningContainer()
	c.OOMKilled = true
	hist := newHist()
	actions := decide(desired, Observed{Containers: []ObservedContainer{c}}, now, hist)
	if !hasKind(actions, ActionEmitOOM) {
		t.Fatalf("OOM event not emitted: %v", kinds(actions))
	}
	// Once emitted, not again.
	hist.OOMEmitted[c.ID] = true
	actions = decide(desired, Observed{Containers: []ObservedContainer{c}}, now, hist)
	if hasKind(actions, ActionEmitOOM) {
		t.Fatalf("OOM event emitted twice: %v", kinds(actions))
	}
}

func TestDecide_OnFailurePolicyOnlyRestartsNonZeroExit(t *testing.T) {
	dep := runningDep()
	dep.Services[0].Restart = "on-failure"
	desired := DesiredState{Deployments: []DesiredDeployment{dep}}
	c := runningContainer()
	c.State = "exited"
	c.ExitCode = 0
	if actions := decide(desired, Observed{Containers: []ObservedContainer{c}}, now, newHist()); hasKind(actions, ActionStart) {
		t.Fatalf("on-failure restarted a clean exit: %v", kinds(actions))
	}
	c.ExitCode = 1
	if actions := decide(desired, Observed{Containers: []ObservedContainer{c}}, now, newHist()); !hasKind(actions, ActionStart) {
		t.Fatalf("on-failure did not restart a failing exit: %v", kinds(actions))
	}
}

func TestDecide_NoPolicyNeverRestarts(t *testing.T) {
	dep := runningDep()
	dep.Services[0].Restart = "no"
	desired := DesiredState{Deployments: []DesiredDeployment{dep}}
	c := runningContainer()
	c.State = "exited"
	actions := decide(desired, Observed{Containers: []ObservedContainer{c}}, now, newHist())
	if hasKind(actions, ActionStart) {
		t.Fatalf("restarted with policy no: %v", kinds(actions))
	}
}

func TestDecide_StaleCreatingMarkedFailed(t *testing.T) {
	dep := runningDep()
	dep.State = apitypes.StateCreating
	dep.CreatedAt = now.Add(-staleCreateWindow - time.Minute)
	desired := DesiredState{Deployments: []DesiredDeployment{dep}}
	actions := decide(desired, Observed{}, now, newHist())
	if !hasKind(actions, ActionMarkFailed) {
		t.Fatalf("stale creating not marked failed: %v", kinds(actions))
	}
}

func TestDecide_DeletingFinished(t *testing.T) {
	dep := runningDep()
	dep.State = apitypes.StateDeleting
	desired := DesiredState{Deployments: []DesiredDeployment{dep}}
	actions := decide(desired, Observed{}, now, newHist())
	if !hasKind(actions, ActionFinishDelete) {
		t.Fatalf("deleting not finished: %v", kinds(actions))
	}
}

func TestDecide_LockedDeploymentNotOrphaned(t *testing.T) {
	// A deployment present in desired with InFlight=true (engine lock held)
	// must NOT have its live container treated as an orphan: it is in byDep.
	dep := runningDep()
	dep.InFlight = true
	dep.ID = "app-1"
	container := ObservedContainer{ID: "c1", Labels: map[string]string{
		translate.LabelDeployment: "app-1",
		translate.LabelService:    "web",
	}}
	hist := newHist()
	seen := Observed{Containers: []ObservedContainer{container}}
	hist.Orphans["c1"] = now // would trigger removal if it were an orphan
	actions := decide(DesiredState{Deployments: []DesiredDeployment{dep}}, seen, now, hist)
	if hasKind(actions, ActionRemoveOrphan) {
		t.Fatalf("locked deployment's container was orphaned: %v", kinds(actions))
	}

	// Control: the same container with NO deployment in desired IS an orphan.
	actions = decide(DesiredState{}, seen, now, hist)
	if !hasKind(actions, ActionRemoveOrphan) {
		t.Fatalf("absent deployment's container not orphaned: %v", kinds(actions))
	}
}
