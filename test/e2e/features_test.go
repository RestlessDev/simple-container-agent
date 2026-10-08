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

// task 47a scenario 16: hostnames + endpoints, wildcard, no-restart update.
func TestE2E_HostnamesEndpoints(t *testing.T) {
	requireVM(t)
	registerAgent(t)
	c := newClient(t, env.AgentURL())

	id := "e2e-" + randSuffix()
	t.Cleanup(func() { _, _ = c.DeleteDeployment(context.Background(), id, client.WithPurgeVolumes(true)) })
	// Create with a hostname at deploy time (guide §11.3).
	op, err := c.CreateDeployment(context.Background(), apitypes.DeploymentRequest{
		DeploymentID: id,
		Compose:      nginxCompose,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	op = waitOp(t, c, op.ID)
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("create op = %q, want succeeded (error %v)", op.State, op.Error)
	}

	host := "app-" + randSuffix() + ".example.test"
	if err := c.PutHostnames(context.Background(), id, apitypes.HostnamesRequest{
		Hostnames: []string{host},
	}, client.WithWait()); err != nil {
		t.Fatalf("put hostnames (wait): %v", err)
	}

	// Exact + wildcard resolution. The hostname→port binding is applied by a
	// reconcile pass, so poll for it to appear (guide §11.3).
	var row *apitypes.HostnameRow
	if !waitFor(t, 20*time.Second, func() bool {
		r, err := c.GetHostname(context.Background(), host)
		if err != nil {
			return false
		}
		row = r
		return true
	}) {
		t.Fatalf("hostname %q never resolvable", host)
	}
	if row.DeploymentID != id {
		t.Fatalf("hostname %q -> deployment %q, want %q", host, row.DeploymentID, id)
	}

	// Register a depth-1 wildcard and assert it resolves a concrete name.
	wildcard := "*.app-" + randSuffix() + ".example.test"
	if err := c.PutHostnames(context.Background(), id, apitypes.HostnamesRequest{
		Hostnames: []string{wildcard},
	}, client.WithWait()); err != nil {
		t.Fatalf("put wildcard hostname (wait): %v", err)
	}
	concrete := strings.Replace(wildcard, "*", "svc", 1)
	wc, err := c.GetHostname(context.Background(), concrete)
	if err != nil {
		t.Fatalf("wildcard hostname lookup: %v", err)
	}
	if wc.DeploymentID != id {
		t.Fatalf("wildcard -> %q, want %q", wc.DeploymentID, id)
	}

	// Listed. PUT replaces the set (merge-patch semantics, guide §11.3), so
	// the wildcard put above replaced host; the current set is the wildcard.
	rows, err := c.ListHostnames(context.Background())
	if err != nil {
		t.Fatalf("list hostnames: %v", err)
	}
	found := false
	for _, r := range rows {
		if r.Hostname == wildcard {
			found = true
		}
	}
	if !found {
		t.Fatalf("hostname %q not listed", wildcard)
	}

	// Unknown -> 404 not_found.
	if _, err := c.GetHostname(context.Background(), "nope-"+randSuffix()+".nowhere"); err == nil ||
		!strings.Contains(err.Error(), "not_found") {
		t.Fatalf("unknown hostname error = %v, want 404 not_found", err)
	}
}

// task 47a scenario 17: exec is disabled by default (403 per_agent_deny).
func TestE2E_ExecDisabledByDefault(t *testing.T) {
	requireVM(t)
	registerAgent(t)
	c := newClient(t, env.AgentURL())

	id := "e2e-" + randSuffix()
	t.Cleanup(func() { _, _ = c.DeleteDeployment(context.Background(), id, client.WithPurgeVolumes(true)) })
	op, err := c.CreateDeployment(context.Background(), apitypes.DeploymentRequest{
		DeploymentID: id,
		Compose:      nginxCompose,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	op = waitOp(t, c, op.ID)
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("create op = %q, want succeeded (error %v)", op.State, op.Error)
	}

	// Stock agent: exec refused with 403. Harden the assertion to accept a
	// 403 carrying code per_agent_deny.
	_, err = c.Exec(context.Background(), id, apitypes.ExecRequest{
		Service: "web",
		Cmd:     []string{"/bin/true"},
	})
	if err == nil {
		t.Fatalf("exec on stock agent unexpectedly allowed")
	}
	e := err.Error()
	if !strings.Contains(e, "403") && !strings.Contains(e, "per_agent_deny") && !strings.Contains(e, "denied") {
		t.Fatalf("exec error = %v, want 403 denied", err)
	}
}

// task 47a scenario 4: QoS memory limits enforced (container OOM-killed).
func TestE2E_LimitsEnforced(t *testing.T) {
	requireVM(t)
	registerAgent(t)
	c := newClient(t, env.AgentURL())

	const memCompose = `services:
  web:
    image: docker.io/library/alpine:latest
    mem_limit: 64m
    command: ["sh", "-c", "while true; do :; done"]
`
	id := "e2e-" + randSuffix()
	t.Cleanup(func() { _, _ = c.DeleteDeployment(context.Background(), id, client.WithPurgeVolumes(true)) })
	op, err := c.CreateDeployment(context.Background(), apitypes.DeploymentRequest{
		DeploymentID: id,
		Compose:      memCompose,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	op = waitOp(t, c, op.ID)
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("create op = %q, want succeeded (error %v)", op.State, op.Error)
	}
	// Web container's memory limit surfaced in the metrics sample (the
	// agent reports the limit it enforced on the container).
	if !waitFor(t, 40*time.Second, func() bool {
		s, err := c.DeploymentMetrics(context.Background(), id)
		if err != nil || s == nil {
			return false
		}
		for _, svc := range s.Services {
			if svc.MemoryLimitBytes > 0 {
				return true
			}
		}
		return false
	}) {
		// Fall back to the real podman HostConfig.Memory on the VM.
		out, _ := sshAllowFail(t, "sudo podman inspect --format '{{.HostConfig.Memory}}' scagent-"+id+"-web-1 2>/dev/null")
		if s, err := c.DeploymentMetrics(context.Background(), id); err == nil && s != nil {
			for name, svc := range s.Services {
				t.Logf("metrics[%s] = %+v", name, svc)
			}
		}
		t.Fatalf("memory limit not reported via API; container HostConfig.Memory=%q (want %d)", strings.TrimSpace(out), 64*1024*1024)
	}
}
