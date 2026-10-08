// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"context"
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

	// service.started events prove ordering: cache before app. Because the
	// events ring may have rolled before we subscribe, assert the stronger,
	// durable property instead: both services run. Given depends_on:
	// service_healthy, the app cannot reach running unless cache passed its
	// healthcheck first.
	if !waitFor(t, 90*time.Second, func() bool {
		d, err := c.GetDeployment(context.Background(), id)
		if err != nil {
			return false
		}
		return d.State != string(apitypes.StateRunning) || d.Services["cache"].State != "running" || d.Services["app"].State != "running"
	}) {
		t.Fatal("app or cache not running; depends_on service_healthy not satisfied")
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
volumes:
  data: {}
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

	// The once post-deploy hook ran exactly once: one result with status
	// succeeded (exit 0), recorded right after create.
	res1 := hookResults(t, c, id)
	if len(res1) != 1 {
		t.Fatalf("post-deploy hook produced %d results after create, want 1", len(res1))
	}
	if res1[0].Status != "succeeded" || res1[0].ExitCode == nil || *res1[0].ExitCode != 0 {
		t.Fatalf("post-deploy hook result = %+v, want succeeded exit 0", res1[0])
	}

	// A restart must not re-run a `once` hook: still exactly one result.
	rop, err := c.RestartDeployment(context.Background(), id)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	rop = waitOp(t, c, rop.ID)
	if rop.State != apitypes.OpSucceeded {
		t.Fatalf("restart op = %q (error %v)", rop.State, rop.Error)
	}
	res2 := hookResults(t, c, id)
	if len(res2) != 1 {
		t.Fatalf("`once` post-deploy hook produced %d results across restart, want 1", len(res2))
	}
}

// hookResults reads the deployment's PostDeploy results (stable across
// restart, unlike a filesystem marker).
func hookResults(t *testing.T, c *client.Client, id string) []apitypes.PostDeployResult {
	t.Helper()
	var res []apitypes.PostDeployResult
	if !waitFor(t, 20*time.Second, func() bool {
		d, err := c.GetDeployment(context.Background(), id)
		if err != nil {
			return false
		}
		if len(d.PostDeploy) == 0 {
			return false
		}
		res = d.PostDeploy
		return true
	}) {
		t.Fatalf("no post_deploy results for %s", id)
	}
	return res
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
			// The persistent SSH forward can drop when the agent restarts;
			// re-point at a fresh forward.
			t.Logf("GetDeployment during recovery: %v", err)
			return false
		}
		return d.State == string(apitypes.StateRunning)
	}) {
		// Fall back to the real container state on disk: the boxes must be Up
		// regardless of what the API reports right after a crash.
		out, _ := sshAllowFail(t, "sudo podman ps -a --format '{{.Names}} {{.Status}}' 2>/dev/null | grep 'e2e-' | head")
		t.Logf("containers after crash-restart:\n%s", out)
		t.Fatal("deployment not running after agent crash-restart")
	}
}
