// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"context"
	"io"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/client"
)

// task 47a scenario 15: dry-run and validate.
func TestE2E_DryRunAndValidate(t *testing.T) {
	requireVM(t)
	registerAgent(t)
	c := newClient(t, env.AgentURL())

	// POST /deployments?dry_run=true: valid, no side effects.
	id := "e2e-" + randSuffix()
	dr, err := c.DryRunDeployment(context.Background(), apitypes.DeploymentRequest{
		DeploymentID: id,
		Compose:      nginxCompose,
	})
	if err != nil {
		t.Fatalf("dry-run: %v", err)
	}
	if !dr.Valid {
		t.Fatalf("dry-run valid=false, want true (violations %v)", dr.Violations)
	}
	// No side effects: no containers, no deployments, no ports.
	cs, _ := sshAllowFail(t, "podman ps -aq | wc -l")
	if strings.TrimSpace(cs) != "0" {
		t.Fatalf("dry-run left containers? ps -a: %s", cs)
	}
	list, err := c.ListDeployments(context.Background(), client.ListOptions{})
	if err != nil {
		t.Fatalf("list after dry-run: %v", err)
	}
	for _, d := range list.Items {
		if d.DeploymentID == id {
			t.Fatalf("dry-run created a real deployment %s", id)
		}
	}
	if dr.Ports != 1 {
		t.Fatalf("dry-run ports = %d, want 1 (published 8080:80)", dr.Ports)
	}

	// POST /compose/validate: same result via the other endpoint.
	v, err := c.ValidateCompose(context.Background(), apitypes.ComposeValidateRequest{Compose: nginxCompose})
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	if !v.Valid {
		t.Fatalf("compose/validate valid=false, want true (violations %v)", v.Violations)
	}

	// A privileged compose is rejected by policy.
	priv := "services:\n  web:\n    image: docker.io/library/nginx:alpine\n    privileged: true\n"
	pv, err := c.ValidateCompose(context.Background(), apitypes.ComposeValidateRequest{Compose: priv})
	if err != nil {
		t.Fatalf("privileged validate: %v", err)
	}
	if pv.Valid {
		t.Fatalf("privileged compose valid=true, want false")
	}
	found := false
	for _, vi := range pv.Violations {
		if vi.Rule == apitypes.RulePrivileged {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("no rule %q in violations: %v", apitypes.RulePrivileged, pv.Violations)
	}

	// A REAL create of the same privileged compose is rejected. The create
	// handler starts the op asynchronously and the admit step reports the
	// violation as operation error code policy_violation (the guide's
	// validate...admit pipeline; see task 21), so we accept either a
	// synchronous 422 or a failed op carrying the code.
	op, err := c.CreateDeployment(context.Background(), apitypes.DeploymentRequest{
		DeploymentID: "e2e-" + randSuffix(),
		Compose:      priv,
	})
	var perr string
	if err != nil {
		perr = err.Error()
	} else if op != nil {
		final := waitOp(t, c, op.ID)
		if final.State != apitypes.OpFailed {
			t.Fatalf("privileged create op state=%q, want failed (error %v)", final.State, final.Error)
		}
		if final.Error != nil {
			perr = final.Error.Code + " " + final.Error.Message
		}
	}
	if !strings.Contains(perr, "policy_violation") {
		t.Fatalf("privileged create error = %q, want code policy_violation", perr)
	}
}

// task 47a scenario 8: logs, metrics, Prometheus.
func TestE2E_LogsAndMetrics(t *testing.T) {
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

	// A deployment "echo" marker via a second service isn't needed; nginx
	// writes to its access log when hit. Trigger a request for a log line.
	list, _ := c.ListDeployments(context.Background(), client.ListOptions{})
	hostPort := 0
	for _, d := range list.Items {
		if d.DeploymentID != id {
			continue
		}
		for _, p := range d.Ports {
			if p.ContainerPort == 80 {
				hostPort = p.HostPort
			}
		}
	}
	if hostPort != 0 {
		ssh(t, "curl -s -o /dev/null http://127.0.0.1:"+strconv.Itoa(hostPort)+"/ >/dev/null 2>&1")
	}

	// Logs snapshot contains nginx access/error output.
	lines, err := c.Logs(context.Background(), id, client.LogOptions{Tail: -1})
	if err != nil {
		t.Fatalf("logs: %v", err)
	}
	all := ""
	for ln := range lines {
		all += ln.Line
	}
	if all == "" {
		t.Fatalf("logs empty for deployment %s", id)
	}

	// Container metrics non-zero. The first measurement window is up to
	// 5 s after create (guide §15.2), so poll instead of asserting once.
	var dm *apitypes.DeploymentSample
	if !waitFor(t, 30*time.Second, func() bool {
		s, err := c.DeploymentMetrics(context.Background(), id)
		if err != nil {
			return false
		}
		if s == nil || len(s.Services) == 0 {
			return false
		}
		dm = s
		return true
	}) {
		t.Fatalf("no service metrics reported for %s within 30s", id)
	}
	_ = dm

	// Host metrics present.
	hm, err := c.HostMetrics(context.Background())
	if err != nil {
		t.Fatalf("host metrics: %v", err)
	}
	if hm == nil || hm.CPU.Percent <= 0 {
		t.Fatalf("host metrics missing: %v", hm)
	}

	// Prometheus endpoint parses.
	rc, err := c.PrometheusText(context.Background())
	if err != nil {
		t.Fatalf("prometheus: %v", err)
	}
	defer rc.Close()
	body, _ := io.ReadAll(rc)
	if !strings.Contains(string(body), "scagent_") {
		t.Fatalf("prometheus output lacks scagent_ metrics")
	}
}
