// SPDX-License-Identifier: Apache-2.0

package hostrestart

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/events"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

type fakeHost struct {
	needed   bool
	pkgs     []string
	boot     string
	busy     bool
	restarts int
	err      error
}

func (h *fakeHost) RestartNeeded() (bool, []string) { return h.needed, h.pkgs }
func (h *fakeHost) BootID() (string, error)         { return h.boot, nil }
func (h *fakeHost) BootTime() time.Time             { return time.Time{} }
func (h *fakeHost) PackagesBusy() bool              { return h.busy }
func (h *fakeHost) Restart(context.Context) error   { h.restarts++; return h.err }

type env struct {
	t      *testing.T
	m      *Manager
	h      *fakeHost
	st     *state.Store
	clk    *sys.FakeClock
	pol    *apitypes.HostRestartPolicy
	ops    int
	paused bool
	events []events.Event
}

func (e *env) Publish(ev events.Event) { e.events = append(e.events, ev) }

// start is a Tuesday noon, UTC.
var start = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

func newEnv(t *testing.T) *env {
	t.Helper()
	clk := sys.NewFakeClock(start)
	e := &env{t: t, clk: clk, st: testutil.TempStoreClock(t, clk),
		h:   &fakeHost{needed: true, pkgs: []string{"linux-base"}, boot: "boot-1"},
		pol: &apitypes.HostRestartPolicy{Enabled: true, WindowMinutes: 1}}
	e.m = &Manager{Host: e.h, Store: e.st, Events: e, Clock: clk, AgentID: "agent-1", Allowed: true,
		Log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		Policy:     func(context.Context) *apitypes.HostRestartPolicy { return e.pol },
		Unfinished: func(context.Context) (int, error) { return e.ops, nil },
		Pause:      func(p bool) { e.paused = p }}
	e.report(0)
	return e
}

func (e *env) check() {
	e.t.Helper()
	if err := e.m.check(context.Background()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) report(up time.Duration) {
	e.t.Helper()
	if err := e.m.reportBoot(context.Background(), e.clk.Now().Add(-up)); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) status() apitypes.HostRestart {
	e.t.Helper()
	s, err := e.m.Status(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

func (e *env) goTo(at time.Time) { e.clk.Advance(at.Sub(e.clk.Now())) }

func (e *env) types() []string {
	var out []string
	for _, ev := range e.events {
		out = append(out, ev.Type)
	}
	return out
}

func (e *env) wantScheduled(at time.Time) {
	e.t.Helper()
	s := e.status()
	if s.State != apitypes.HostRestartScheduled || !s.ScheduledAt.Equal(at) {
		e.t.Fatalf("status = %+v (scheduled_at %v), want scheduled at %v", s, s.ScheduledAt, at)
	}
}

// Noon + 24 h of notice is Wednesday noon, so the first window is Thursday.
var firstNight = time.Date(2026, 12, 24, 3, 0, 0, 0, time.UTC)

func TestPlan_NextWindowAfterNotice(t *testing.T) {
	e := newEnv(t)
	e.check()
	e.wantScheduled(firstNight)
	s := e.status()
	if want := firstNight.Add(7 * 24 * time.Hour); !s.LatestAt.Equal(want) {
		t.Fatalf("latest_at = %v, want %v", s.LatestAt, want)
	}
	if got := e.types(); !slices.Equal(got, []string{apitypes.EventHostRestartNeeded, apitypes.EventHostRestartScheduled}) {
		t.Fatalf("events = %v", got)
	}
	e.check()
	if len(e.events) != 2 {
		t.Fatalf("a second check repeated events: %v", e.types())
	}
}

func TestPlan_OffWithoutPolicyOrLocalPermission(t *testing.T) {
	for name, set := range map[string]func(*env){
		"no policy":       func(e *env) { e.pol = nil },
		"policy disabled": func(e *env) { e.pol.Enabled = false },
		"local setting":   func(e *env) { e.m.Allowed = false },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			set(e)
			e.check()
			e.clk.Advance(60 * 24 * time.Hour)
			e.check()
			if s := e.status(); s.State != apitypes.HostRestartNeeded || s.ScheduledAt != nil || e.h.restarts != 0 {
				t.Fatalf("status = %+v, restarts = %d", s, e.h.restarts)
			}
			var ae *apierr.Error
			if _, err := e.m.Schedule(context.Background(), e.clk.Now().Add(time.Hour)); !errors.As(err, &ae) || ae.Details["reason"] != "not_enabled" {
				t.Fatalf("Schedule = %v", err)
			}
		})
	}
}

func TestPlan_TimezoneAndJitter(t *testing.T) {
	e := newEnv(t)
	p := apitypes.HostRestartPolicy{Enabled: true, WindowStart: "02:00", Timezone: "America/New_York", WindowMinutes: 120}.WithDefaults()
	open := time.Date(2026, 12, 24, 7, 0, 0, 0, time.UTC) // 02:00 EST
	seen := map[time.Time]bool{}
	for _, id := range []string{"a", "b", "c", "d", "e", "f"} {
		e.m.AgentID = id
		at := e.m.window(p, start.Add(24*time.Hour))
		if at.Before(open) || !at.Before(open.Add(2*time.Hour)) {
			t.Fatalf("agent %s restarts at %v, outside the window", id, at)
		}
		seen[at] = true
	}
	if len(seen) < 3 {
		t.Fatalf("agents share restart times: %v", seen)
	}
}

func TestSchedule_DelayAndLimits(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if _, err := e.m.Schedule(ctx, start.Add(time.Hour)); err == nil {
		t.Fatal("scheduled a restart nobody needs")
	}
	e.check()
	latest := *e.status().LatestAt
	for _, bad := range []time.Time{start, start.Add(-time.Hour), latest.Add(time.Second)} {
		var ae *apierr.Error
		if _, err := e.m.Schedule(ctx, bad); !errors.As(err, &ae) || ae.Code != apierr.InvalidRequest {
			t.Fatalf("Schedule(%v) = %v, want invalid_request", bad, err)
		}
	}
	to := firstNight.Add(50 * time.Hour)
	st, err := e.m.Schedule(ctx, to)
	if err != nil || st.ScheduledBy != apitypes.ScheduledByControlPlane || !st.LatestAt.Equal(latest) {
		t.Fatalf("Schedule = %+v, %v", st, err)
	}
	// Neither the old time nor a new policy overrides the choice.
	e.goTo(firstNight.Add(time.Minute))
	e.pol = &apitypes.HostRestartPolicy{Enabled: true, WindowStart: "05:00", WindowMinutes: 1}
	e.check()
	e.wantScheduled(to)
	if e.h.restarts != 0 {
		t.Fatal("restarted at the old time")
	}
	e.goTo(to)
	e.check()
	if e.h.restarts != 1 || !e.paused || e.status().State != apitypes.HostRestartRestarting {
		t.Fatalf("restarts = %d, paused = %v, status = %+v", e.h.restarts, e.paused, e.status())
	}
	e.check()
	if e.h.restarts != 1 {
		t.Fatal("restarted twice")
	}
}

func TestDue_WaitsForOperationsThenNextNight(t *testing.T) {
	for _, what := range []string{"operation", "packages"} {
		t.Run(what, func(t *testing.T) {
			e := newEnv(t)
			e.check()
			if what == "packages" {
				e.h.busy = true
			} else {
				e.ops = 1
			}
			e.goTo(firstNight)
			e.check()
			e.wantScheduled(firstNight)
			e.clk.Advance(busyWait)
			e.check()
			e.wantScheduled(firstNight.Add(24 * time.Hour))
			// Busy on every night: at the latest time it goes anyway.
			for range 20 {
				if e.h.restarts > 0 {
					break
				}
				e.goTo(*e.status().ScheduledAt)
				e.check()
				e.clk.Advance(busyWait)
				e.check()
			}
			if e.h.restarts != 1 || e.clk.Now().Before(firstNight.Add(7*24*time.Hour)) {
				t.Fatalf("restarts = %d at %v", e.h.restarts, e.clk.Now())
			}
		})
	}
}

func TestDue_MissedTimeMovesToNextNight(t *testing.T) {
	e := newEnv(t)
	e.check()
	e.goTo(firstNight.Add(9 * time.Hour)) // the agent was down until noon
	e.check()
	e.wantScheduled(firstNight.Add(24 * time.Hour))
	if e.h.restarts != 0 {
		t.Fatal("restarted at noon")
	}
}

func TestRestart_FailureIsRetriedNextNight(t *testing.T) {
	e := newEnv(t)
	e.check()
	e.goTo(firstNight)
	e.h.err = errors.New("refused")
	if err := e.m.check(context.Background()); err == nil {
		t.Fatal("the failure was swallowed")
	}
	if e.paused {
		t.Fatal("the reconciler stayed paused")
	}
	e.wantScheduled(firstNight.Add(24 * time.Hour))
	// systemd accepted it but the host never went down.
	e.h.err = nil
	e.goTo(firstNight.Add(24 * time.Hour))
	e.check()
	e.clk.Advance(restartTimeout)
	e.check()
	if e.paused {
		t.Fatal("the reconciler stayed paused after a restart that never happened")
	}
	e.wantScheduled(firstNight.Add(48 * time.Hour))
}

func TestNeedGone_DropsPlan(t *testing.T) {
	e := newEnv(t)
	e.check()
	e.h.needed = false
	e.check()
	if s := e.status(); s.State != apitypes.HostRestartNotNeeded {
		t.Fatalf("status = %+v", s)
	}
}

func (e *env) addDeployment(id string, isDown bool) {
	e.t.Helper()
	ctx := context.Background()
	if err := e.st.CreateDeployment(ctx, state.Deployment{ID: id, State: apitypes.StateRunning, Desired: apitypes.StateRunning, IDMapIndex: -1}); err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.UpsertService(ctx, state.Service{DeploymentID: id, Name: "web", ImageRef: "x", State: "running"}); err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.UpdateServiceState(ctx, id, "web", "exited", isDown); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) restarted() []apitypes.HostRestarted {
	var out []apitypes.HostRestarted
	for _, ev := range e.events {
		if ev.Type == apitypes.EventHostRestarted {
			var r apitypes.HostRestarted
			if err := json.Unmarshal(ev.Data, &r); err != nil {
				e.t.Fatal(err)
			}
			out = append(out, r)
		}
	}
	return out
}

func TestReport_AfterPlannedRestart(t *testing.T) {
	e := newEnv(t)
	e.check()
	e.goTo(firstNight)
	e.check()
	e.addDeployment("ok", false)
	e.addDeployment("broken", true)

	// A slow boot: longer than restartTimeout.
	e.h.boot, e.h.needed = "boot-2", false
	e.clk.Advance(15 * time.Minute)
	e.report(10 * time.Second)
	e.check()
	e.report(time.Minute)
	if got := e.restarted(); len(got) != 0 {
		t.Fatalf("reported before the deployments settled: %+v", got)
	}
	e.report(settleMax)
	got := e.restarted()
	if len(got) != 1 || !got[0].Planned || got[0].Deployments.Total != 2 || got[0].Deployments.Running != 1 ||
		!slices.Equal(got[0].NotRunning, []string{"broken"}) {
		t.Fatalf("host.restarted = %+v", got)
	}
	e.report(settleMax)
	e.check()
	if len(e.restarted()) != 1 || e.status().State != apitypes.HostRestartNotNeeded {
		t.Fatalf("after the report: %v, %+v", e.types(), e.status())
	}
}

func TestReport_UnplannedRestartKeepsNewNeed(t *testing.T) {
	e := newEnv(t)
	e.check()
	e.h.boot = "boot-2" // something else restarted it; the flag is still set
	e.report(time.Minute)
	if got := e.restarted(); len(got) != 1 || got[0].Planned {
		t.Fatalf("host.restarted = %+v", got)
	}
	e.check()
	e.wantScheduled(firstNight)
}

func TestLinux_ReadsHost(t *testing.T) {
	root := t.TempDir()
	put := func(p, s string) {
		t.Helper()
		_ = os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
		if err := os.WriteFile(filepath.Join(root, p), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := sys.NewFakeRunner()
	l := Linux{Root: root, Run: run}
	if need, _ := l.RestartNeeded(); need || l.PackagesBusy() || !l.BootTime().IsZero() {
		t.Fatal("empty host")
	}
	put("run/reboot-required", "*** System restart required ***\n")
	put("run/reboot-required.pkgs", "linux-image\nlibc6\nlinux-image\n")
	put("proc/stat", "cpu 1 2\nbtime 1700000000\n")
	put("var/lib/dpkg/lock-frontend", "")
	if need, pkgs := l.RestartNeeded(); !need || !slices.Equal(pkgs, []string{"libc6", "linux-image"}) {
		t.Fatalf("RestartNeeded = %v %v", need, pkgs)
	}
	if l.BootTime().Unix() != 1700000000 || l.PackagesBusy() {
		t.Fatalf("boot %v busy %v", l.BootTime(), l.PackagesBusy())
	}
	run.On("systemctl", "is-system-running").Return(sys.Result{ExitCode: 1, Stdout: []byte("stopping\n")}, nil)
	run.On("systemctl", "--no-block", "reboot").Return(sys.Result{ExitCode: 1, Stderr: []byte("denied")}, nil)
	if !l.Stopping(context.Background()) || l.Restart(context.Background()) == nil {
		t.Fatal("systemctl results misread")
	}
}
