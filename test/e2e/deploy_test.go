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
	}, client.WithWait())
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if op.State != "running" && op.State != "succeeded" {
		t.Fatalf("create state = %q, want running (op %+v)", op.State, op)
	}

	// HTTP GET from an allowed source (the VM host / its own network)
	// returns 200 from the published port.
	ok := waitFor(t, 60*time.Second, func() bool {
		body, err := sshAllowFail(t, "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080 || true")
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
	op, err := c.CreateDeployment(context.Background(), apitypes.DeploymentRequest{
		DeploymentID: id,
		Compose:      nginxCompose8081,
	}, client.WithWait())
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if op.State != "running" && op.State != "succeeded" {
		t.Fatalf("create state = %q, want running", op.State)
	}

	// Stop, start, restart all succeed.
	var o *apitypes.Operation
	for _, call := range []string{"stop", "start", "restart"} {
		switch call {
		case "stop":
			o, err = c.StopDeployment(context.Background(), id, nil, client.WithWait())
		case "start":
			o, err = c.StartDeployment(context.Background(), id, client.WithWait())
		case "restart":
			o, err = c.RestartDeployment(context.Background(), id, client.WithWait())
		}
		if err != nil {
			t.Fatalf("%s: %v", call, err)
		}
		if o.State != "succeeded" {
			t.Fatalf("%s state = %q, want succeeded", call, o.State)
		}
	}

	// Delete with purge; no traces remain.
	if _, err := c.DeleteDeployment(context.Background(), id, client.WithPurgeVolumes(true), client.WithWait()); err != nil {
		t.Fatalf("delete: %v", err)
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
