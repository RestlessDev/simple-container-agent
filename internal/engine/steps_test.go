// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// healthReq is happyReq with a healthchecked db that web depends on.
func healthReq() apitypes.DeploymentRequest {
	req := happyReq()
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    depends_on:
      db:
        condition: service_healthy
  db:
    image: docker.io/library/postgres:16
    healthcheck:
      test: ["CMD", "pg_isready"]
      interval: 1s
`
	return req
}

// orderReq is happyReq with web depending on db (service_started).
func orderReq() apitypes.DeploymentRequest {
	req := happyReq()
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    depends_on:
      db:
        condition: service_started
  db:
    image: docker.io/library/postgres:16
`
	return req
}

// waitContainerID polls until the plan-named container exists (the
// create pipeline runs asynchronously).
func waitContainerID(t *testing.T, env *testEnv, name string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		containers, err := env.fake.ListContainers(context.Background(), map[string]string{"scagent.deployment": "app-1"})
		if err != nil {
			t.Fatalf("ListContainers: %v", err)
		}
		for _, c := range containers {
			if c.Name == name {
				return c.ID
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("container %s not created", name)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// startOrder returns the service names in StartContainer call order.
func startOrder(t *testing.T, env *testEnv, res apitypes.Deployment) []string {
	t.Helper()
	idToSvc := map[string]string{}
	for name, svc := range res.Services {
		idToSvc[svc.ContainerID] = name
	}
	var order []string
	for _, c := range env.fake.Calls() {
		if strings.HasPrefix(c, "StartContainer:") {
			id := strings.TrimPrefix(c, "StartContainer:")
			svc, ok := idToSvc[id]
			if !ok {
				t.Fatalf("StartContainer for unknown id %s", id)
			}
			order = append(order, svc)
		}
	}
	return order
}

func TestCreate_StartsInDependencyOrder(t *testing.T) {
	env := newTestEngine(t)
	op := createAndWait(t, env, orderReq())
	res := resultDeployment(t, op)
	order := startOrder(t, env, res)
	if len(order) != 2 || order[0] != "db" || order[1] != "web" {
		t.Fatalf("start order = %v, want [db web]", order)
	}
}

func TestCreate_WaitsForHealthyDependency(t *testing.T) {
	env := newTestEngine(t)
	op, err := env.e.Create(context.Background(), healthReq())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	// db becomes healthy after the first health poll.
	env.fake.SetHealth(waitContainerID(t, env, "scagent-app-1-db-1"), "healthy")
	done := waitForOpAdvancing(t, env, op.ID)
	if done.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded (error %s)", done.State, done.ErrorJSON)
	}
	res := resultDeployment(t, done)
	order := startOrder(t, env, res)
	if len(order) != 2 || order[0] != "db" || order[1] != "web" {
		t.Fatalf("start order = %v, want [db web]", order)
	}
}

func TestCreate_HealthWaitTimeoutFailsAndRollsBack(t *testing.T) {
	env := newTestEngine(t)
	op := createAndWait(t, env, healthReq())
	opError(t, op)
	assertRolledBack(t, env, "app-1")
}

func TestDryRun_NoSideEffects(t *testing.T) {
	env := newTestEngine(t)
	res, err := env.e.DryRun(context.Background(), happyReq())
	if err != nil {
		t.Fatalf("DryRun: %v", err)
	}
	if !res.Valid {
		t.Fatalf("valid = false, want true: %+v", res.Violations)
	}
	assertNoPodmanCalls(t, env)
	assertNoDeploymentRow(t, env, "app-1")
	if _, err := env.st.GetOperation(context.Background(), "op_000000000000000000000000"); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("dry run created an operation (err %v)", err)
	}
	allocs, err := env.alloc.ForDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("ForDeployment: %v", err)
	}
	if len(allocs) != 0 {
		t.Fatalf("dry run allocated ports: %v", allocs)
	}
}

func TestDryRun_ListsAllPolicyViolations(t *testing.T) {
	env := newTestEngine(t)
	req := happyReq()
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    privileged: true
    pid: host
`
	res, err := env.e.DryRun(context.Background(), req)
	if err != nil {
		t.Fatalf("DryRun: %v", err)
	}
	if res.Valid {
		t.Fatalf("valid = true, want false")
	}
	if len(res.Violations) != 2 {
		t.Fatalf("violations = %+v, want 2", res.Violations)
	}
	rules := map[string]bool{}
	for _, v := range res.Violations {
		rules[v.Rule] = true
	}
	if !rules["privileged"] || !rules["host_pid_ipc"] {
		t.Fatalf("violation rules = %v, want privileged and host_pid_ipc", rules)
	}
}

func TestDryRun_ReportsBudgetAndPorts(t *testing.T) {
	env := newTestEngine(t)
	res, err := env.e.DryRun(context.Background(), happyReq())
	if err != nil {
		t.Fatalf("DryRun: %v", err)
	}
	if res.Budget.MemoryBytes != 2<<30 {
		t.Fatalf("budget.memory = %d, want 2 GiB", res.Budget.MemoryBytes)
	}
	if res.Ports != 2 {
		t.Fatalf("ports = %d, want 2", res.Ports)
	}
	if len(res.Normalized) == 0 {
		t.Fatalf("normalized empty")
	}
}

func TestDryRun_CapacityFitsFalseWhenFull(t *testing.T) {
	env := newTestEngine(t)
	// Fill the host with a running deployment.
	createAndWait(t, env, happyReq())
	req := happyReq()
	req.DeploymentID = "app-2"
	mem := int64(8 << 30)
	req.Services = map[string]apitypes.ServiceOverlay{
		"web": {Resources: &apitypes.ServiceResources{MemoryBytes: &mem}},
		"db":  {Resources: &apitypes.ServiceResources{MemoryBytes: &mem}},
	}
	req.Resources = nil
	res, err := env.e.DryRun(context.Background(), req)
	if err != nil {
		t.Fatalf("DryRun: %v", err)
	}
	if !res.Valid {
		t.Fatalf("valid = false, want true (capacity is not a violation)")
	}
	if res.Capacity.Fits {
		t.Fatalf("capacity.fits = true, want false")
	}
}

func TestDryRun_WarningsForIgnoredKeys(t *testing.T) {
	env := newTestEngine(t)
	req := happyReq()
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    deploy:
      replicas: 3
`
	res, err := env.e.DryRun(context.Background(), req)
	if err != nil {
		t.Fatalf("DryRun: %v", err)
	}
	if !res.Valid {
		t.Fatalf("valid = false, want true")
	}
	found := false
	for _, w := range res.Warnings {
		if w == "services.web.deploy.replicas ignored" {
			found = true
		}
	}
	if !found {
		t.Fatalf("warnings = %v, want services.web.deploy.replicas ignored", res.Warnings)
	}
}

func TestDryRun_DoesNotOpenSecrets(t *testing.T) {
	env := newTestEngine(t)
	req := happyReq()
	req.EnvSecret = sealedEnv(t, env.sealer, "app-1", map[string]string{"DB_PASSWORD": "hunter2"})
	req.RegistryAuth = []apitypes.RegistryAuth{
		sealedAuth(t, env.sealer, "app-1", "ghcr.io", map[string]string{"username": "u", "password": "p"}),
	}
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    environment:
      DB_PASSWORD: ${DB_PASSWORD}
`
	res, err := env.e.DryRun(context.Background(), req)
	if err != nil {
		t.Fatalf("DryRun: %v", err)
	}
	if !res.Valid {
		t.Fatalf("valid = false, want true: %+v", res.Violations)
	}
	if n := env.sealer.OpenCount(); n != 0 {
		t.Fatalf("sealer opened %d values in dry run, want 0", n)
	}
}

func TestDryRun_HoldsNoReservation(t *testing.T) {
	env := newTestEngine(t)
	res, err := env.e.DryRun(context.Background(), happyReq())
	if err != nil {
		t.Fatalf("DryRun: %v", err)
	}
	if !res.Capacity.Fits {
		t.Fatalf("capacity.fits = false, want true")
	}
	// The real create must still fit: the dry run held nothing.
	op := createAndWait(t, env, happyReq())
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op.State)
	}
}
