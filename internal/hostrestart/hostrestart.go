// SPDX-License-Identifier: Apache-2.0

// Package hostrestart restarts the host when an installed update needs it
// (guide §18.6). It notices the need, plans a time in the nightly window of
// the fleet config's policy, lets the control plane move it, restarts the
// host once no operation is running, and reports how the deployments came
// back. Without a policy it only reports the need.
package hostrestart

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"
	_ "time/tzdata" // the policy names IANA zones; minimal hosts lack them

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/events"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

const (
	// tick is how often the need and the plan are checked.
	tick = 30 * time.Second
	// busyWait is how long a due restart waits for running operations
	// before it moves to the next night.
	busyWait = 30 * time.Minute
	// missedAfter is how late a restart may start. An agent that was down
	// at the planned time must not restart the host in the middle of the
	// day.
	missedAfter = time.Hour
	// restartTimeout is how long the host may take to go down before the
	// attempt counts as failed.
	restartTimeout = 10 * time.Minute
	// settleMin and settleMax bound how long after a boot the deployments
	// are given to come back before host.restarted reports on them.
	settleMin = 45 * time.Second
	settleMax = 5 * time.Minute
)

// State keys in the kv table.
const (
	keyPlan = "host_restart"
	keyBoot = "host_boot_id"
)

// Host is the machine the agent runs on.
type Host interface {
	// RestartNeeded reports whether an installed update waits for a
	// restart, and which packages asked for it.
	RestartNeeded() (bool, []string)
	// BootID changes with every boot.
	BootID() (string, error)
	BootTime() time.Time
	// PackagesBusy reports that packages are being installed.
	PackagesBusy() bool
	Restart(ctx context.Context) error
}

// Store is the state the manager needs; *state.Store satisfies it.
type Store interface {
	KVGet(ctx context.Context, key string) ([]byte, error)
	KVPut(ctx context.Context, key string, val []byte) error
	KVDelete(ctx context.Context, key string) error
	ListDeployments(ctx context.Context, f state.DeploymentFilter) ([]state.Deployment, error)
	ListServices(ctx context.Context, depID string) ([]state.Service, error)
}

// Manager plans and performs host restarts.
type Manager struct {
	Host   Host
	Store  Store
	Events interface{ Publish(events.Event) }
	Clock  sys.Clock
	Log    *slog.Logger
	// AgentID picks this agent's minute in the window.
	AgentID string
	// Allowed is the operator's local setting (features.host_restarts).
	Allowed bool
	// Policy returns the fleet config's host_restarts, nil when unset.
	Policy func(ctx context.Context) *apitypes.HostRestartPolicy
	// Unfinished counts operations that have not finished.
	Unfinished func(ctx context.Context) (int, error)
	// Pause stops (or resumes) the reconciler around the restart.
	Pause func(paused bool)

	mu sync.Mutex
}

// plan is the persisted record of one pending restart. It exists from the
// moment the need is noticed until the host has restarted.
type plan struct {
	Reasons      []string   `json:"reasons,omitempty"`
	NeededSince  time.Time  `json:"needed_since"`
	ScheduledAt  *time.Time `json:"scheduled_at,omitempty"`
	LatestAt     *time.Time `json:"latest_at,omitempty"`
	ScheduledBy  string     `json:"scheduled_by,omitempty"`
	Policy       string     `json:"policy,omitempty"` // the policy it was made under
	RestartingAt *time.Time `json:"restarting_at,omitempty"`
}

// Run checks every 30 s until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	started := m.Clock.Now()
	for {
		if err := m.reportBoot(ctx, started); err != nil {
			m.Log.Warn("host restart: report", "err", err)
		}
		if err := m.check(ctx); err != nil {
			m.Log.Warn("host restart: check", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-m.Clock.After(tick):
		}
	}
}

// Status reports the pending restart.
func (m *Manager) Status(ctx context.Context) (apitypes.HostRestart, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.load(ctx)
	if err != nil {
		return apitypes.HostRestart{}, err
	}
	return status(p), nil
}

// Schedule moves the planned restart to at (PUT /agent/host-restart).
func (m *Manager) Schedule(ctx context.Context, at time.Time) (apitypes.HostRestart, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.load(ctx)
	if err != nil {
		return apitypes.HostRestart{}, err
	}
	switch {
	case p == nil:
		return apitypes.HostRestart{}, apierr.NewCode(apierr.Conflict, "the host does not need a restart").
			WithDetails("reason", "not_needed")
	case p.ScheduledAt == nil:
		return apitypes.HostRestart{}, apierr.NewCode(apierr.Conflict,
			"host restarts are not enabled (fleet config host_restarts, or features.host_restarts on the host)").
			WithDetails("reason", "not_enabled")
	case p.RestartingAt != nil:
		return apitypes.HostRestart{}, apierr.NewCode(apierr.Conflict, "the host is already restarting").
			WithDetails("reason", "restarting")
	case !at.After(m.Clock.Now()):
		return apitypes.HostRestart{}, apierr.NewCode(apierr.InvalidRequest, "scheduled_at must be in the future").
			WithDetails("parameter", "scheduled_at")
	case at.After(*p.LatestAt):
		return apitypes.HostRestart{}, apierr.NewCode(apierr.InvalidRequest, "scheduled_at is later than latest_at").
			WithDetails("parameter", "scheduled_at").WithDetails("latest_at", p.LatestAt.Format(time.RFC3339))
	}
	at = at.UTC()
	p.ScheduledAt, p.ScheduledBy = &at, apitypes.ScheduledByControlPlane
	if err := m.save(ctx, p); err != nil {
		return apitypes.HostRestart{}, err
	}
	m.publish(apitypes.EventHostRestartScheduled, status(p))
	return status(p), nil
}

// check notices the need, keeps the plan current and starts a due restart.
func (m *Manager) check(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	// A restart that has not been reported yet still owns the plan.
	if reported, err := m.bootReported(ctx); err != nil || !reported {
		return err
	}
	now := m.Clock.Now().UTC()
	p, err := m.load(ctx)
	if err != nil {
		return err
	}
	if p != nil && p.RestartingAt != nil {
		if now.Sub(*p.RestartingAt) < restartTimeout {
			return nil // going down
		}
		m.Log.Error("the host did not restart; trying again the next night")
		m.Pause(false)
		p.RestartingAt = nil
		return m.postpone(ctx, p, now)
	}
	needed, reasons := m.Host.RestartNeeded()
	if !needed {
		if p == nil {
			return nil
		}
		return m.Store.KVDelete(ctx, keyPlan)
	}
	if p == nil {
		p = &plan{Reasons: reasons, NeededSince: now}
		if err := m.save(ctx, p); err != nil {
			return err
		}
		m.publish(apitypes.EventHostRestartNeeded, status(p))
	} else if !slices.Equal(p.Reasons, reasons) {
		p.Reasons = reasons
		if err := m.save(ctx, p); err != nil {
			return err
		}
	}

	pol := m.policy(ctx)
	if pol == nil {
		if p.ScheduledAt == nil {
			return nil
		}
		p.ScheduledAt, p.LatestAt, p.ScheduledBy, p.Policy = nil, nil, "", ""
		if err := m.save(ctx, p); err != nil {
			return err
		}
		m.publish(apitypes.EventHostRestartNeeded, status(p))
		return nil
	}
	// A new policy makes a new plan, with fresh notice, unless the control
	// plane chose the time.
	if key := fingerprint(*pol); p.ScheduledAt == nil ||
		(p.Policy != key && p.ScheduledBy != apitypes.ScheduledByControlPlane) {
		at := m.window(*pol, now.Add(time.Duration(*pol.NoticeHours)*time.Hour))
		latest := at.Add(time.Duration(*pol.MaxDelayHours) * time.Hour)
		p.ScheduledAt, p.LatestAt, p.ScheduledBy, p.Policy = &at, &latest, apitypes.ScheduledByAgent, key
		if err := m.save(ctx, p); err != nil {
			return err
		}
		m.publish(apitypes.EventHostRestartScheduled, status(p))
	}

	late := now.Sub(*p.ScheduledAt)
	switch {
	case late < 0:
		return nil
	case late > missedAfter:
		return m.postpone(ctx, p, now)
	}
	n, err := m.Unfinished(ctx)
	if err != nil {
		return err
	}
	if n > 0 || m.Host.PackagesBusy() {
		switch {
		case late < busyWait:
			return nil // try again at the next tick
		case now.Before(*p.LatestAt):
			return m.postpone(ctx, p, now)
		}
		// Nothing left to postpone to: operations are closed as interrupted
		// after the boot.
		m.Log.Warn("host restart: restarting with operations running; the latest time has passed", "operations", n)
	}
	return m.restart(ctx, p, now)
}

// restart takes the host down.
func (m *Manager) restart(ctx context.Context, p *plan, now time.Time) error {
	p.RestartingAt = &now
	if err := m.save(ctx, p); err != nil {
		return err
	}
	m.Pause(true)
	m.publish(apitypes.EventHostRestarting, status(p))
	m.Log.Info("restarting the host for updates", "packages", p.Reasons)
	if err := m.Host.Restart(ctx); err != nil {
		m.Pause(false)
		p.RestartingAt = nil
		return errors.Join(fmt.Errorf("restart the host: %w", err), m.postpone(ctx, p, now))
	}
	return nil
}

// postpone moves the restart to the next window, or to the latest time
// allowed when that comes first.
func (m *Manager) postpone(ctx context.Context, p *plan, now time.Time) error {
	pol := m.policy(ctx)
	if pol == nil {
		return m.save(ctx, p) // the next check drops the schedule
	}
	at := m.window(*pol, now.Add(time.Minute))
	if p.LatestAt != nil && p.LatestAt.After(now) && p.LatestAt.Before(at) {
		at = *p.LatestAt
	}
	p.ScheduledAt, p.ScheduledBy = &at, apitypes.ScheduledByAgent
	if err := m.save(ctx, p); err != nil {
		return err
	}
	m.publish(apitypes.EventHostRestartScheduled, status(p))
	return nil
}

// reportBoot publishes host.restarted once per boot, when the deployments
// are back or have had settleMax to come back. The boot id is stored after
// the event, so an agent restart in between repeats the report rather than
// losing it.
func (m *Manager) reportBoot(ctx context.Context, started time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, err := m.Host.BootID()
	if err != nil {
		return err
	}
	prev, err := m.Store.KVGet(ctx, keyBoot)
	if err != nil && !errors.Is(err, state.ErrNotFound) {
		return err
	}
	if string(prev) == id {
		return nil
	}
	if len(prev) == 0 {
		return m.Store.KVPut(ctx, keyBoot, []byte(id)) // first run
	}
	up := m.Clock.Now().Sub(started)
	if up < settleMin {
		return nil // no reconciler pass has seen the containers yet
	}
	res := apitypes.HostRestarted{BootedAt: m.Host.BootTime().UTC(), NotRunning: []string{}}
	deps, err := m.Store.ListDeployments(ctx, state.DeploymentFilter{Desired: apitypes.StateRunning})
	if err != nil {
		return err
	}
	for _, d := range deps {
		svcs, err := m.Store.ListServices(ctx, d.ID)
		if err != nil {
			return err
		}
		res.Deployments.Total++
		if d.State != apitypes.StateRunning || slices.ContainsFunc(svcs, func(s state.Service) bool { return s.Down }) {
			res.NotRunning = append(res.NotRunning, d.ID)
			continue
		}
		res.Deployments.Running++
	}
	if len(res.NotRunning) > 0 && up < settleMax {
		return nil
	}
	p, err := m.load(ctx)
	if err != nil {
		return err
	}
	res.Planned = p != nil && p.RestartingAt != nil
	m.publish(apitypes.EventHostRestarted, res)
	if err := m.Store.KVDelete(ctx, keyPlan); err != nil {
		return err
	}
	return m.Store.KVPut(ctx, keyBoot, []byte(id))
}

// bootReported reports whether the current boot is the one on record.
func (m *Manager) bootReported(ctx context.Context) (bool, error) {
	id, err := m.Host.BootID()
	if err != nil {
		return false, err
	}
	prev, err := m.Store.KVGet(ctx, keyBoot)
	if err != nil && !errors.Is(err, state.ErrNotFound) {
		return false, err
	}
	return string(prev) == id, nil
}

// policy returns the effective policy, nil when restarts are off.
func (m *Manager) policy(ctx context.Context) *apitypes.HostRestartPolicy {
	if !m.Allowed {
		return nil
	}
	p := m.Policy(ctx)
	if p == nil || !p.Enabled || p.Validate() != nil {
		return nil
	}
	d := p.WithDefaults()
	return &d
}

// window returns this agent's first restart time at or after from.
func (m *Manager) window(p apitypes.HostRestartPolicy, from time.Time) time.Time {
	loc, err := time.LoadLocation(p.Timezone)
	if err != nil {
		loc = time.UTC // Validate has checked it
	}
	start, _ := time.Parse("15:04", p.WindowStart)
	h := fnv.New32a()
	_, _ = h.Write([]byte(m.AgentID))
	offset := time.Duration(h.Sum32()%uint32(p.WindowMinutes)) * time.Minute
	local := from.In(loc)
	// Yesterday's window may still be open after midnight.
	for day := -1; ; day++ {
		at := time.Date(local.Year(), local.Month(), local.Day()+day, start.Hour(), start.Minute(), 0, 0, loc).Add(offset)
		if !at.Before(from) {
			return at.UTC()
		}
	}
}

func (m *Manager) load(ctx context.Context) (*plan, error) {
	raw, err := m.Store.KVGet(ctx, keyPlan)
	if errors.Is(err, state.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p plan
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("stored plan: %w", err)
	}
	return &p, nil
}

func (m *Manager) save(ctx context.Context, p *plan) error {
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return m.Store.KVPut(ctx, keyPlan, raw)
}

func (m *Manager) publish(typ string, v any) {
	raw, _ := json.Marshal(v)
	m.Events.Publish(events.Event{Type: typ, Time: m.Clock.Now(), Data: raw})
}

// status maps the plan onto the API shape.
func status(p *plan) apitypes.HostRestart {
	if p == nil {
		return apitypes.HostRestart{State: apitypes.HostRestartNotNeeded, Reasons: []string{}}
	}
	out := apitypes.HostRestart{
		State: apitypes.HostRestartNeeded, Reasons: p.Reasons, NeededSince: &p.NeededSince,
		ScheduledAt: p.ScheduledAt, LatestAt: p.LatestAt, ScheduledBy: p.ScheduledBy,
	}
	if out.Reasons == nil {
		out.Reasons = []string{}
	}
	switch {
	case p.RestartingAt != nil:
		out.State = apitypes.HostRestartRestarting
	case p.ScheduledAt != nil:
		out.State = apitypes.HostRestartScheduled
	}
	return out
}

func fingerprint(p apitypes.HostRestartPolicy) string {
	raw, _ := json.Marshal(p)
	return strings.TrimSpace(string(raw))
}
