// SPDX-License-Identifier: Apache-2.0

package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/compose/translate"
	"github.com/RestlessDev/simple-container-agent/internal/config"
	"github.com/RestlessDev/simple-container-agent/internal/engine"
	"github.com/RestlessDev/simple-container-agent/internal/firewall"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/quota"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Deps is everything the reconciler needs.
type Deps struct {
	Store    *state.Store
	Podman   podman.Client
	Engine   *engine.Engine
	Quota    quota.Manager
	Firewall FirewallSync
	Clock    sys.Clock
	Cfg      config.Config
	Log      *slog.Logger
	// BootTime is when the host booted; zero turns off restarting what a
	// host restart stopped.
	BootTime time.Time
	// HostStopping reports that the host is shutting down; nil means never.
	HostStopping func(ctx context.Context) bool
	// OOMKilled reports, once per kill, that the kernel killed a process
	// of the container for memory. It backs up Podman's flag, which can be
	// false for such a container; nil means only that flag counts.
	OOMKilled func(containerID string) bool
}

// FirewallSync is the subset of the firewall applier the reconciler
// uses; *firewall.Applier satisfies it.
type FirewallSync interface {
	Apply(ctx context.Context) error
}

// Reconciler makes reality match the desired state in SQLite.
type Reconciler struct {
	deps Deps
	mu   sync.Mutex
	kick chan struct{}
	hist History

	// paused is set while a self-update drains; Pass then skips the
	// observe-decide-execute cycle (and the firewall/state persist), so
	// nothing mutates Docker/podman while the binary is swapped out.
	paused bool
}

// New returns a Reconciler. Log may be nil.
func New(d Deps) *Reconciler {
	if d.Log == nil {
		d.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Reconciler{
		deps: d,
		kick: make(chan struct{}, 1),
		hist: History{
			Restarts:     map[string][]time.Time{},
			Crashlooping: map[string]bool{},
			Orphans:      map[string]time.Time{},
			Resume:       map[string]bool{},
		},
	}
}

// SetPaused pauses (or resumes) the reconciler. While paused, Pass is a
// no-op: no observe, no actions, no firewall/state writes. The self-update
// drain (task 46) calls SetPaused(true) before the swap and the watchdog
// calls SetPaused(false) once the new process is healthy (the restart
// re-runs the startup pass anyway).
func (r *Reconciler) SetPaused(paused bool) {
	r.mu.Lock()
	r.paused = paused
	r.mu.Unlock()
	if !paused {
		r.Kick("resume")
	}
}

// Paused reports whether the reconciler is paused.
func (r *Reconciler) Paused() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.paused
}

// Run runs the loop: a startup pass, then one pass per interval or on
// Kick. Podman events are a hint only (a die/start/stop of a managed
// container kicks a pass early).
func (r *Reconciler) Run(ctx context.Context) {
	// Subscribe to events before the startup pass so a test that waits
	// for the pass to finish knows the subscription is live.
	events, err := r.deps.Podman.Events(ctx, time.Now())
	if err == nil {
		go r.watchEvents(ctx, events)
	} else {
		r.deps.Log.Warn("reconcile: events subscription unavailable", "err", err)
	}
	if _, err := r.Pass(ctx); err != nil {
		r.deps.Log.Error("reconcile: startup pass", "err", err)
	}
	interval := time.Duration(r.deps.Cfg.Reconcile.Interval)
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := r.deps.Clock.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C():
			if _, err := r.Pass(ctx); err != nil {
				r.deps.Log.Error("reconcile: pass", "err", err)
			}
		case <-r.kick:
			r.drainKicks() // absorb a burst of kicks into this pass
			if _, err := r.Pass(ctx); err != nil {
				r.deps.Log.Error("reconcile: pass (kick)", "err", err)
			}
			r.drainKicks() // absorb kicks that arrived during the pass
		}
	}
}

// drainKicks drops every pending kick: they all mean the same thing
// ("reconcile soon"), so a burst collapses into the pass just run.
func (r *Reconciler) drainKicks() {
	for {
		select {
		case <-r.kick:
		default:
			return
		}
	}
}

// watchEvents kicks a pass when a managed container changes state.
func (r *Reconciler) watchEvents(ctx context.Context, events <-chan podman.Event) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			if ev.Labels[engineManagedLabel] == "true" {
				r.emitServiceEvent(ctx, ev)
				r.Kick(ev.Labels[engineDeploymentLabel])
			}
		}
	}
}

// emitServiceEvent records the container-level lifecycle events of guide
// §15.3 from Podman's event stream: service.started (start),
// service.died (died/die, with exit_code and oom_killed), service.oom
// after it when the container was OOM-killed, and service.unhealthy (a
// health_status event reporting unhealthy). service.crashloop comes from
// the pass itself.
func (r *Reconciler) emitServiceEvent(ctx context.Context, ev podman.Event) {
	depID := ev.Labels[engineDeploymentLabel]
	svc := ev.Labels[engineServiceLabel]
	if depID == "" || svc == "" {
		return
	}
	var types []string
	data := map[string]any{"container_id": ev.ID}
	switch ev.Action {
	case "start":
		types = []string{apitypes.EventServiceStarted}
	case "died", "die":
		types = []string{apitypes.EventServiceDied}
		data["exit_code"] = ev.ExitCode
		// Always ask, so that a kill is not left for a later death.
		oom := r.deps.OOMKilled != nil && r.deps.OOMKilled(ev.ID)
		if info, err := r.deps.Podman.InspectContainer(ctx, ev.ID); err == nil {
			oom = oom || info.OOMKilled
			if ev.ExitCode == 0 && info.ExitCode != 0 {
				data["exit_code"] = info.ExitCode
			}
		}
		data["oom_killed"] = oom
		if oom {
			types = append(types, apitypes.EventServiceOOM)
		}
	case "health_status":
		if ev.Health != "unhealthy" {
			return
		}
		types = []string{apitypes.EventServiceUnhealthy}
	default:
		return
	}
	ts := ev.Time
	if ts.IsZero() {
		ts = r.deps.Clock.Now()
	}
	for _, typ := range types {
		d := data
		if typ == apitypes.EventServiceOOM {
			d = map[string]any{"container_id": ev.ID}
		}
		if _, err := r.deps.Store.AppendEvent(ctx, state.Event{
			TS: ts.UTC(), Type: typ, DeploymentID: depID, Service: svc, DataJSON: mustJSON(d),
		}); err != nil {
			r.deps.Log.Warn("reconcile: append service event", "type", typ, "deployment", depID, "err", err)
		}
	}
}

// Kick requests a pass soon. It is non-blocking and coalescing: any
// number of kicks while a pass is pending collapse into one.
func (r *Reconciler) Kick(depID string) {
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

// PassReport is the outcome of one pass.
type PassReport struct {
	Actions []Action
	Errors  []error
}

// Pass runs one observe-decide-execute cycle.
func (r *Reconciler) Pass(ctx context.Context) (PassReport, error) {
	r.mu.Lock()
	paused := r.paused
	r.mu.Unlock()
	if paused {
		return PassReport{}, nil
	}
	desired, observed, err := r.observe(ctx)
	if err != nil {
		return PassReport{}, err
	}
	// While the host shuts down, systemd stops the containers. Recording
	// that (or repairing it) would lose which ones to bring back.
	if r.deps.HostStopping != nil && anyStopped(desired, observed) && r.deps.HostStopping(ctx) {
		return PassReport{}, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.noteInterrupted(desired, observed)

	// Load persisted crashlooping marks and clear the ones the CP acted
	// on (the deployment was updated after the mark).
	for _, d := range desired.Deployments {
		at, ok, err := r.deps.Store.CrashloopingAt(ctx, d.ID)
		if err != nil {
			r.deps.Log.Warn("reconcile: crashlooping mark", "deployment", d.ID, "err", err)
			continue
		}
		if ok && d.UpdatedAt.After(at) {
			if err := r.deps.Store.ClearCrashlooping(ctx, d.ID); err != nil {
				r.deps.Log.Warn("reconcile: clear crashlooping", "deployment", d.ID, "err", err)
			}
			delete(r.hist.Crashlooping, d.ID)
		} else if ok {
			r.hist.Crashlooping[d.ID] = true
		}
	}

	now := r.deps.Clock.Now()
	actions := decide(desired, observed, now, &r.hist)
	report := r.execute(ctx, desired, observed, actions, now, &r.hist)

	// Re-apply the firewall every pass: idempotent and cheap when nothing
	// changed. (Volume quotas live on the directories' XFS project ids and
	// survive restarts; the engine sets them on create, update and restore.)
	if err := r.deps.Firewall.Apply(ctx); err != nil {
		report.Errors = append(report.Errors, err)
	}
	if err := r.persistObserved(ctx, desired, observed); err != nil {
		report.Errors = append(report.Errors, err)
	}
	return report, nil
}

// findContainer returns the observed container of a service, or nil.
func findContainer(observed Observed, depID, svc string) *ObservedContainer {
	for i, c := range observed.Containers {
		if c.Labels[translate.LabelDeployment] == depID && c.Labels[translate.LabelService] == svc {
			return &observed.Containers[i]
		}
	}
	return nil
}

// anyStopped reports whether a container that was running at the last
// pass no longer is.
func anyStopped(desired DesiredState, observed Observed) bool {
	for _, d := range desired.Deployments {
		for _, svc := range d.Services {
			if c := findContainer(observed, d.ID, svc.Name); svc.LastState == "running" && c != nil && c.State != "running" {
				return true
			}
		}
	}
	return false
}

// noteInterrupted remembers the services a host restart stopped until
// they run again. The stored state cannot carry that: the first pass
// after the boot overwrites it, and a start may need several tries.
func (r *Reconciler) noteInterrupted(desired DesiredState, observed Observed) {
	for _, d := range desired.Deployments {
		for i := range d.Services {
			svc := &d.Services[i]
			key := serviceKey(d.ID, svc.Name)
			c := findContainer(observed, d.ID, svc.Name)
			switch {
			case d.Desired != apitypes.StateRunning || c == nil || c.State == "running" || !c.StartedAt.Before(r.deps.BootTime):
				delete(r.hist.Resume, key)
			case interrupted(*c, svc, r.deps.BootTime):
				r.hist.Resume[key] = true
			}
		}
	}
}

// persistObserved caches the observed container states in the services
// table (the last-observed state GET /deployments serves). A container
// that is missing maps to "" (the engine's convention for unknown).
func (r *Reconciler) persistObserved(ctx context.Context, desired DesiredState, observed Observed) error {
	for _, d := range desired.Deployments {
		for _, svc := range d.Services {
			state := ""
			c := findContainer(observed, d.ID, svc.Name)
			if c != nil {
				state = c.State
			}
			isDown := down(d, svc, c, r.hist.Resume[serviceKey(d.ID, svc.Name)])
			if err := r.deps.Store.UpdateServiceState(ctx, d.ID, svc.Name, state, isDown); err != nil {
				return err
			}
		}
	}
	return nil
}

// execute applies the actions and updates the history.
func (r *Reconciler) execute(ctx context.Context, desired DesiredState, observed Observed, actions []Action, now time.Time, hist *History) PassReport {
	report := PassReport{}
	for _, a := range actions {
		switch a.Kind {
		case ActionStart, ActionRecreate:
			if _, err := r.deps.Engine.Start(ctx, a.Deployment, a.Service); err != nil {
				report.Errors = append(report.Errors, err)
				continue
			}
			key := serviceKey(a.Deployment, a.Service)
			hist.Restarts[key] = append(hist.Restarts[key], now)
			report.Actions = append(report.Actions, a)
		case ActionStop:
			if _, err := r.deps.Engine.Stop(ctx, a.Deployment, a.Service, 0); err != nil {
				report.Errors = append(report.Errors, err)
				continue
			}
			report.Actions = append(report.Actions, a)
		case ActionFinishDelete:
			if _, err := r.deps.Engine.Delete(ctx, a.Deployment, engine.DefaultDeleteOptions()); err != nil {
				report.Errors = append(report.Errors, err)
				continue
			}
			report.Actions = append(report.Actions, a)
		case ActionMarkFailed:
			if err := r.deps.Engine.AbandonCreate(ctx, a.Deployment, errors.New(a.Reason)); err != nil {
				report.Errors = append(report.Errors, err)
				continue
			}
			report.Actions = append(report.Actions, a)
		case ActionRemoveOrphan:
			if err := r.removeOrphan(ctx, a); err != nil {
				report.Errors = append(report.Errors, err)
				continue
			}
			delete(hist.Orphans, a.Resource)
			report.Actions = append(report.Actions, a)
		case ActionMarkCrashlooping:
			if err := r.deps.Store.MarkCrashlooping(ctx, a.Deployment, now); err != nil {
				report.Errors = append(report.Errors, err)
				continue
			}
			hist.Crashlooping[a.Deployment] = true
			_, _ = r.deps.Store.AppendEvent(ctx, state.Event{
				TS:           now,
				Type:         apitypes.EventServiceCrashloop,
				DeploymentID: a.Deployment,
				Service:      a.Service,
				DataJSON:     []byte("{}"),
			})
			report.Actions = append(report.Actions, a)
		case ActionResetBackoff:
			delete(hist.Restarts, serviceKey(a.Deployment, a.Service))
			report.Actions = append(report.Actions, a)
		}
	}

	// Record first-sight orphans so the next pass removes them.
	for _, res := range observed.Networks {
		noteOrphan(res, desired, hist, now)
	}
	for _, res := range observed.Volumes {
		noteOrphan(res, desired, hist, now)
	}
	for _, res := range observed.Secrets {
		noteOrphan(res, desired, hist, now)
	}
	for _, c := range observed.Containers {
		depID := c.Labels[engineDeploymentLabel]
		if depID == "" {
			continue
		}
		if !hasDeployment(desired, depID) {
			if _, seen := hist.Orphans[c.ID]; !seen {
				hist.Orphans[c.ID] = now
			}
		}
	}
	return report
}

// noteOrphan records the first sight of a managed resource whose
// deployment no longer exists.
func noteOrphan(res ObservedResource, desired DesiredState, hist *History, now time.Time) {
	if res.Labels[engineManagedLabel] != "true" {
		return
	}
	depID := res.Labels[engineDeploymentLabel]
	if depID == "" {
		return
	}
	if hasDeployment(desired, depID) {
		return
	}
	if _, seen := hist.Orphans[res.Name]; !seen {
		hist.Orphans[res.Name] = now
	}
}

// hasDeployment reports whether the desired state contains depID.
func hasDeployment(desired DesiredState, depID string) bool {
	for _, d := range desired.Deployments {
		if d.ID == depID {
			return true
		}
	}
	return false
}

// removeOrphan removes one orphaned resource.
func (r *Reconciler) removeOrphan(ctx context.Context, a Action) error {
	switch a.ResourceType {
	case "container":
		return r.deps.Podman.RemoveContainer(ctx, a.Resource, true)
	case "network":
		return r.deps.Podman.RemoveNetwork(ctx, a.Resource)
	case "volume":
		return r.deps.Podman.RemoveVolume(ctx, a.Resource, true)
	case "secret":
		return r.deps.Podman.RemoveSecret(ctx, a.Resource)
	}
	return nil
}

// mustJSON marshals v, panicking on failure (values are static).
func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// engineManagedLabel and engineDeploymentLabel are the resource labels
// (spec §12.1); aliased here to avoid importing the engine.
const (
	engineManagedLabel    = "scagent.managed"
	engineDeploymentLabel = "scagent.deployment"
	engineServiceLabel    = "scagent.service"
)

var _ FirewallSync = (*firewall.Applier)(nil)
