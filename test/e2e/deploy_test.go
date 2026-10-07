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

const nginxCompose = `services:
  web:
    image: docker.io/library/nginx:alpine
    ports:
      - "8080:80"
`

const nginxCompose8081 = `services:
  web:
    image: docker.io/library/nginx:alpine
    ports:
      - "8081:80"
`

// task 47a scenario 2.
func TestE2E_DeployNginxCompose(t *testing.T) {
	requireVM(t)
	registerAgent(t)
	agentURL := env.AgentURL()
	c := newClient(t, agentURL)

	id := "e2e-" + randSuffix()
	t.Cleanup(func() { _, _ = c.DeleteDeployment(context.Background(), id, client.WithPurgeVolumes(true)) })

	op, err := c.CreateDeployment(context.Background(), apitypes.DeploymentRequest{
		DeploymentID: id,
		Compose:      nginxCompose,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	// Poll the create operation to completion (the wait form returns a
	// Deployment object, not an Operation, per guide §11.1).
	op = waitOp(t, c, op.ID)
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("create op = %q, want succeeded (error %v)", op.State, op.Error)
	}

	// HTTP GET from an allowed source (the VM host / its own network)
	// returns 200 from the published port.
	list, err := c.ListDeployments(context.Background(), client.ListOptions{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	hostPort := 0
	for _, d := range list.Items {
		if d.DeploymentID != id {
			continue
		}
		for _, p := range d.Ports {
			if p.ContainerPort == 80 { // nginx compose publishes 80
				hostPort = p.HostPort
			}
		}
	}
	if hostPort == 0 {
		// Debug-dump the deployment record on failure.
		for _, d := range list.Items {
			if d.DeploymentID != id {
				continue
			}
			t.Logf("deployment %s: state=%s ports=%d services=%v", d.DeploymentID, d.State, len(d.Ports), d.Services)
			for _, p := range d.Ports {
				t.Logf("  port svc=%s cport=%d hport=%d proto=%s", p.Service, p.ContainerPort, p.HostPort, p.Protocol)
			}
		}
		t.Fatalf("no published host port found for %s", id)
	}
	ok := waitFor(t, 60*time.Second, func() bool {
		body, err := sshAllowFail(t, fmt.Sprintf("curl -s -o /dev/null -w '%%{http_code}' http://127.0.0.1:%d || true", hostPort))
		if err != nil {
			return false
		}
		return strings.TrimSpace(body) == "200"
	})
	if !ok {
		t.Fatal("nginx did not serve 200 from inside the VM")
	}
}

// task 47a scenario 6: after delete, no traces remain.
func TestE2E_StopStartRestartDeleteLeavesNoTrace(t *testing.T) {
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
		t.Fatalf("create op = %q, want succeeded (error %v)", op.State, op.Error)
	}

	// Stop, start, restart all succeed.
	var o *apitypes.Operation
	for _, call := range []string{"stop", "start", "restart"} {
		switch call {
		case "stop":
			o, err = c.StopDeployment(context.Background(), id, nil)
		case "start":
			o, err = c.StartDeployment(context.Background(), id)
		case "restart":
			o, err = c.RestartDeployment(context.Background(), id)
		}
		if err != nil {
			t.Fatalf("%s: %v", call, err)
		}
		o = waitOp(t, c, o.ID)
		if o.State != "succeeded" {
			t.Fatalf("%s op = %q, want succeeded (error %v)", call, o.State, o.Error)
		}
	}

	// Delete with purge; no traces remain.
	delOp, err := c.DeleteDeployment(context.Background(), id, client.WithPurgeVolumes(true))
	if err != nil {
		t.Fatalf("delete: %v", err)
	}
	delOp = waitOp(t, c, delOp.ID)
	if delOp.State != "succeeded" {
		t.Fatalf("delete op = %q, want succeeded (error %v)", delOp.State, delOp.Error)
	}

	// Port 8081 is free again (bind test inside the VM).
	ok := waitFor(t, 60*time.Second, func() bool {
		out, err := sshAllowFail(t, "sudo ss -ltnp 2>/dev/null | grep ':8081 ' || true")
		return err == nil && strings.TrimSpace(out) == ""
	})
	if !ok {
		t.Fatal("port 8081 still bound after delete")
	}
}

// helpers ---------------------------------------------------------------

// requireVM skips when the harness did not provide a VM.
func requireVM(t *testing.T) {
	t.Helper()
	if env.VMIP == "" {
		t.Skip("no VM (SCA_E2E_VM_IP unset); run: ./dev/vm-test.sh e2e")
	}
}

// randSuffix returns a short unique suffix for deployment ids.
func randSuffix() string {
	return fmt.Sprintf("%d", time.Now().UnixNano()&0xffffff)
}
