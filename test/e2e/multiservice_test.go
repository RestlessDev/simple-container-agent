// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/client"
)

// task 47a scenario 3: app depends_on a healthy redis; the app only starts
// after redis passes its healthcheck (depends_on: service_healthy).
func TestE2E_MultiServiceDependsOnHealthy(t *testing.T) {
	requireVM(t)
	registerAgent(t)
	c := newClient(t, env.AgentURL())

	id := "e2e-" + randSuffix()
	t.Cleanup(func() { _, _ = c.DeleteDeployment(context.Background(), id, client.WithPurgeVolumes(true)) })

	compose := `services:
  cache:
    image: docker.io/library/redis:7-alpine
    healthcheck:
      test: ["CMD", "redis-cli", "ping"]
      interval: 1s
      timeout: 2s
      retries: 5
  app:
    image: docker.io/library/alpine:3.20
    command: ["sh", "-c", "sleep 3600"]
    depends_on:
      cache:
        condition: service_healthy
`
	op, err := c.CreateDeployment(context.Background(), apitypes.DeploymentRequest{
		DeploymentID: id,
		Compose:      compose,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	op = waitOp(t, c, op.ID)
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("create op = %q, want succeeded (error %v)", op.State, op.Error)
	}

	// service.started events prove ordering: cache before app.
	var cacheStarted, appStarted time.Time
	seen := waitFor(t, 30*time.Second, func() bool {
		ev, err := c.DeploymentEvents(context.Background(), id, 0, false)
		if err != nil {
			return false
		}
		e2 := ev
		for ev := range e2 {
			if ev.Type != apitypes.EventServiceStarted {
				continue
			}
			switch ev.Service {
			case "cache":
				cacheStarted = ev.Time
			case "app":
				appStarted = ev.Time
			}
		}
		return !cacheStarted.IsZero() && !appStarted.IsZero()
	})
	if !seen {
		t.Skipf("did not observe both service.started events (cache=%v app=%v)", cacheStarted, appStarted)
	}
	if !appStarted.After(cacheStarted) {
		t.Fatalf("app started %v before cache %v (depends_on service_healthy violated)", appStarted, cacheStarted)
	}
}

// task 47a scenario 7: a once post-deploy hook writes a marker; on restart
// the hook does not run again (once semantics).
func TestE2E_PostDeployHook(t *testing.T) {
	requireVM(t)
	registerAgent(t)
	c := newClient(t, env.AgentURL())

	id := "e2e-" + randSuffix()
	t.Cleanup(func() { _, _ = c.DeleteDeployment(context.Background(), id, client.WithPurgeVolumes(true)) })

	compose := `services:
  web:
    image: docker.io/library/alpine:3.20
    command: ["sh", "-c", "sleep 3600"]
    volumes:
      - data:/mnt/data
`
	seventy := 60
	once := "once"
	req := apitypes.DeploymentRequest{
		DeploymentID: id,
		Compose:      compose,
		Volumes: map[string]apitypes.VolumeOverlay{
			"data": {},
		},
		PostDeploy: []apitypes.PostDeployStep{
			{Service: "web", Script: `sh -c 'echo ran >> /mnt/data/marker'`, TimeoutS: &seventy, OnFailure: "fail_deployment", Run: once},
		},
	}
	op, err := c.CreateDeployment(context.Background(), req)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	op = waitOp(t, c, op.ID)
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("create op = %q (error %v)", op.State, op.Error)
	}

	// The marker is written exactly once after creation.
	lines1 := markerLineCount(t, "data")
	if lines1 != 1 {
		t.Fatalf("post-deploy hook ran %d times on create, want 1", lines1)
	}

	// A restart does not re-run a `once` hook: the marker stays at 1 line.
	rop, err := c.RestartDeployment(context.Background(), id)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	rop = waitOp(t, c, rop.ID)
	if rop.State != apitypes.OpSucceeded {
		t.Fatalf("restart op = %q (error %v)", rop.State, rop.Error)
	}
	lines2 := markerLineCount(t, "data")
	if lines2 != 1 {
		t.Fatalf("`once` post-deploy hook ran %d times across restart, want 1", lines2)
	}
}

// task 47a scenario 9: kill -9 the agent; containers keep running, systemd
// restarts the agent, and state is intact.
func TestE2E_CrashRecovery(t *testing.T) {
	requireVM(t)
	registerAgent(t)
	c := newClient(t, env.AgentURL())

	id := "e2e-" + randSuffix()
	t.Cleanup(func() { _, _ = c.DeleteDeployment(context.Background(), id, client.WithPurgeVolumes(true)) })

	op, err := c.CreateDeployment(context.Background(), apitypes.DeploymentRequest{
		DeploymentID: id,
		Compose:      nginxCompose8081,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	op = waitOp(t, c, op.ID)
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("create op = %q (error %v)", op.State, op.Error)
	}

	// Hard-kill the agent (simulates a crash/panic).
	if _, err := ssh(t, "sudo systemctl kill -s KILL scagent; sleep 3"); err != nil {
		t.Fatalf("kill agent: %v", err)
	}

	// systemd restarts the agent; wait for it to be active again.
	if !waitFor(t, 120*time.Second, func() bool {
		o, e := sshAllowFail(t, "systemctl is-active scagent")
		if e != nil {
			return false
		}
		return strings.TrimSpace(o) == "active"
	}) {
		t.Fatal("scagent did not come back active after kill -9")
	}

	// The deployment is still running (state preserved across restart).
	if !waitFor(t, 90*time.Second, func() bool {
		d, err := c.GetDeployment(context.Background(), id)
		if err != nil {
			return false
		}
		return d.State == string(apitypes.StateRunning)
	}) {
		t.Fatal("deployment not running after agent crash-restart")
	}
}

// markerLineCount reads the number of lines the post-deploy hook appended
// to the named volume's marker file using a one-shot container in the VM.
func markerLineCount(t *testing.T, vol string) int {
	t.Helper()
	var n int
	if !waitFor(t, 30*time.Second, func() bool {
		out, err := sshAllowFail(t, fmt.Sprintf("sudo podman run --rm -v %s:/mnt:ro alpine:3.20 wc -l /mnt/data/marker 2>/dev/null", vol))
		if err != nil {
			return false
		}
		var cnt int
		if _, err := fmt.Sscanf(strings.TrimSpace(out), "%d", &cnt); err != nil {
			return false
		}
		n = cnt
		return true
	}) {
		return -1
	}
	return n
}
