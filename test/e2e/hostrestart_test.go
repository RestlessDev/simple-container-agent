// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// guide §18.6: an update that needs a restart is reported and planned, the
// control plane moves it, the host restarts at the new time, and everything
// that was running comes back (also without a restart policy) while a
// finished job stays finished.
func TestE2E_PlannedHostRestart(t *testing.T) {
	requireVM(t)
	registerAgent(t)
	ctx := context.Background()
	c := newClient(t, env.AgentURL())
	waitAgentUp(t, c)

	id := "e2e-" + randSuffix()
	deployOK(t, c, apitypes.DeploymentRequest{DeploymentID: id, Compose: `services:
  web:
    image: docker.io/library/nginx:alpine
  job:
    image: docker.io/library/alpine:3.20
    command: ["sleep", "30"]
`})
	waitFor(t, 2*time.Minute, func() bool {
		d, err := c.GetDeployment(ctx, id)
		return err == nil && d.Services["job"].State == "exited" && d.Services["web"].State == "running"
	})
	before, err := c.GetDeployment(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(before.ServicesDown) != 0 {
		t.Fatalf("services_down = %v; a finished job is not down", before.ServicesDown)
	}

	// The need is reported before anything is planned.
	if _, err := ssh(t, "echo linux-base | sudo tee /run/reboot-required.pkgs && sudo touch /run/reboot-required"); err != nil {
		t.Fatal(err)
	}
	wantState := func(state string) *apitypes.HostRestart {
		t.Helper()
		var st *apitypes.HostRestart
		waitFor(t, 90*time.Second, func() bool {
			var err error
			st, err = c.HostRestart(ctx)
			return err == nil && st.State == state
		})
		return st
	}
	if st := wantState(apitypes.HostRestartNeeded); st.ScheduledAt != nil || strings.Join(st.Reasons, ",") != "linux-base" {
		t.Fatalf("host restart = %+v", st)
	}

	// A policy plans it; the control plane moves it.
	pushFleetConfig(t, c, time.Now().Unix(), func(cfg *apitypes.FleetConfig) {
		cfg.HostRestarts = &apitypes.HostRestartPolicy{Enabled: true}
	})
	st := wantState(apitypes.HostRestartScheduled)
	if d := time.Until(*st.ScheduledAt); d < 23*time.Hour || d > 49*time.Hour {
		t.Fatalf("scheduled in %v, want 24 h of notice and the next window", d)
	}
	if _, err := c.ScheduleHostRestart(ctx, st.LatestAt.Add(time.Hour)); err == nil {
		t.Fatal("moved past latest_at")
	}
	boot, _ := ssh(t, "cat /proc/sys/kernel/random/boot_id")
	at := time.Now().Add(75 * time.Second)
	if _, err := c.ScheduleHostRestart(ctx, at); err != nil {
		t.Fatal(err)
	}

	waitFor(t, 5*time.Minute, func() bool {
		now, err := sshAllowFail(t, "cat /proc/sys/kernel/random/boot_id")
		return err == nil && strings.TrimSpace(now) != "" && !strings.Contains(now, strings.TrimSpace(boot)) && strings.Count(now, "-") == 4
	})
	if time.Now().Before(at) {
		t.Fatal("the host restarted before the planned time")
	}
	resetForward()
	c = cFor(t)
	waitAgentUp(t, c)

	var done apitypes.HostRestarted
	waitFor(t, 6*time.Minute, func() bool {
		evs, err := c.Events(ctx, 0, false)
		if err != nil {
			return false
		}
		found := false
		for ev := range evs {
			if ev.Type == apitypes.EventHostRestarted {
				found = json.Unmarshal(ev.Data, &done) == nil
			}
		}
		return found
	})
	t.Logf("host.restarted: %s", mustJSONE2E(done))
	if !done.Planned || done.Deployments.Running < 1 || len(done.NotRunning) != 0 {
		t.Fatalf("host.restarted = %+v", done)
	}
	after, err := c.GetDeployment(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if after.Services["web"].State != "running" || after.Services["job"].State != "exited" || len(after.ServicesDown) != 0 {
		t.Fatalf("after the restart: %+v down=%v", after.Services, after.ServicesDown)
	}
	if after.Services["job"].StartedAt != nil && before.Services["job"].StartedAt != nil &&
		!after.Services["job"].StartedAt.Equal(*before.Services["job"].StartedAt) {
		t.Fatal("the finished job ran again")
	}
	wantState(apitypes.HostRestartNotNeeded)
}

// A container that writes without end stays within the log limit, and its
// newest lines stay readable (guide §15.1).
func TestE2E_ContainerLogLimit(t *testing.T) {
	requireVM(t)
	registerAgent(t)
	c := newClient(t, env.AgentURL())
	waitAgentUp(t, c)
	id := "e2e-" + randSuffix()
	deployOK(t, c, apitypes.DeploymentRequest{DeploymentID: id, Compose: `services:
  web:
    image: docker.io/library/alpine:3.20
    command: ["sh", "-c", "yes 0123456789012345678901234567890123456789 | head -c 150000000; echo the-end; sleep 1000"]
`})
	cont := "scagent-" + id + "-web-1"
	waitFor(t, 3*time.Minute, func() bool {
		out, _ := sshAllowFail(t, "sudo podman logs --tail 1 "+cont+" 2>&1")
		return strings.Contains(out, "the-end")
	})
	out, err := ssh(t, "sudo sh -c 'du -cb $(dirname $(podman inspect -f \"{{.HostConfig.LogConfig.Path}}\" "+cont+"))/ctr.log* | tail -1 | cut -f1'")
	if err != nil {
		t.Fatal(err)
	}
	var n int64
	if _, err := fmt.Sscan(out, &n); err != nil || n == 0 || n > 60<<20 {
		t.Fatalf("log files use %q bytes, want at most the 50 MiB limit", strings.TrimSpace(out))
	}
	t.Logf("150 MB written, %d bytes kept", n)
}
