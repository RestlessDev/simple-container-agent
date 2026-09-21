// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// containerIDFor returns the container id of one service of a
// deployment, or "".
func containerIDFor(t *testing.T, env *testEnv, depID, service string) string {
	t.Helper()
	cs, err := env.fake.ListContainers(context.Background(), map[string]string{deploymentLabel: depID})
	if err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	for _, c := range cs {
		if c.Labels[serviceLabel] == service {
			return c.ID
		}
	}
	return ""
}

// containerState returns the state of one service's container.
func containerState(t *testing.T, env *testEnv, depID, service string) string {
	t.Helper()
	id := containerIDFor(t, env, depID, service)
	if id == "" {
		return "missing"
	}
	info, err := env.fake.InspectContainer(context.Background(), id)
	if err != nil {
		t.Fatalf("InspectContainer: %v", err)
	}
	return info.State
}

// startAndWait runs Start and waits for the operation.
func startAndWait(t *testing.T, env *testEnv, depID, service string) state.Operation {
	t.Helper()
	op, err := env.e.Start(context.Background(), depID, service)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	return waitForOpAdvancing(t, env, op.ID)
}

// stopAndWait runs Stop and waits for the operation.
func stopAndWait(t *testing.T, env *testEnv, depID, service string, timeoutS int) state.Operation {
	t.Helper()
	op, err := env.e.Stop(context.Background(), depID, service, timeoutS)
	if err != nil {
		t.Fatalf("Stop: %v", err)
	}
	return waitForOpAdvancing(t, env, op.ID)
}

// restartAndWait runs Restart and waits for the operation.
func restartAndWait(t *testing.T, env *testEnv, depID, service string) state.Operation {
	t.Helper()
	op, err := env.e.Restart(context.Background(), depID, service)
	if err != nil {
		t.Fatalf("Restart: %v", err)
	}
	return waitForOpAdvancing(t, env, op.ID)
}

// depReq returns happyReq with a different id and start flag.
func depReq(id string, start bool) apitypes.DeploymentRequest {
	req := happyReq()
	req.DeploymentID = id
	req.Start = &start
	return req
}

// depComposeReq is a three-service stack: web depends on db, worker is
// unrelated.
func depComposeReq(id string, start bool) apitypes.DeploymentRequest {
	req := depReq(id, start)
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    depends_on:
      db:
        condition: service_started
  db:
    image: docker.io/library/postgres:16
  worker:
    image: ghcr.io/acme/worker:1.0
`
	return req
}

// execCount counts exec calls running the given script.
func execCount(env *testEnv, script string) int {
	n := 0
	for _, c := range env.fake.ExecCalls() {
		if len(c.Argv) == 3 && c.Argv[0] == "sh" && c.Argv[1] == "-c" && c.Argv[2] == script {
			n++
		}
	}
	return n
}

func TestStart_AlreadyRunningNoop(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, happyReq())
	before := len(env.fake.Calls())
	op := startAndWait(t, env, "app-1", "")
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op.State)
	}
	for _, c := range env.fake.Calls()[before:] {
		if strings.HasPrefix(c, "StartContainer:") || strings.HasPrefix(c, "CreateContainer:") ||
			strings.HasPrefix(c, "RemoveContainer:") {
			t.Fatalf("no-op start made podman calls: %v", c)
		}
	}
	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	if dep.State != apitypes.StateRunning {
		t.Fatalf("deployment state = %s, want running", dep.State)
	}
}

func TestStart_CapacityRecheck(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, happyReq()) // app-1 running, 2 GiB
	createAndWait(t, env, depReq("app-2", false))
	big := depReq("app-3", true)
	budget := int64(4 << 30)
	big.Resources = &apitypes.Resources{MemoryBytes: &budget}
	big.Services = map[string]apitypes.ServiceOverlay{}
	createAndWait(t, env, big) // app-3 running, 4 GiB; 1.5 GiB left

	op := startAndWait(t, env, "app-2", "")
	ed := opError(t, op)
	if ed.Code != apierr.InsufficientCapacity {
		t.Fatalf("code = %s, want insufficient_capacity", ed.Code)
	}
	if ed.Details["resource"] != "memory" {
		t.Fatalf("resource = %v, want memory", ed.Details["resource"])
	}
	for _, k := range []string{"required", "available", "running_deployments"} {
		if _, ok := ed.Details[k]; !ok {
			t.Fatalf("missing %s detail: %v", k, ed.Details)
		}
	}
	// Nothing partially started: app-2's containers are still created.
	if st := containerState(t, env, "app-2", "web"); st != "created" {
		t.Fatalf("app-2 web state = %s, want created", st)
	}
	dep, err := env.st.GetDeployment(context.Background(), "app-2")
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	if dep.State != apitypes.StateStopped {
		t.Fatalf("deployment state = %s, want stopped", dep.State)
	}
}

func TestStart_HostDiskLowRefused(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, depReq("app-2", false))
	*env.diskPct = 5 // the disk fills up meanwhile
	op := startAndWait(t, env, "app-2", "")
	ed := opError(t, op)
	if ed.Code != apierr.HostDiskLow {
		t.Fatalf("code = %s, want host_disk_low", ed.Code)
	}
}

func TestStart_SingleServiceViaServiceParam(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, depComposeReq("app-1", false))
	op := startAndWait(t, env, "app-1", "web")
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op.State)
	}
	if st := containerState(t, env, "app-1", "web"); st != "running" {
		t.Fatalf("web state = %s, want running", st)
	}
	if st := containerState(t, env, "app-1", "db"); st != "running" {
		t.Fatalf("db state = %s, want running", st)
	}
	if st := containerState(t, env, "app-1", "worker"); st != "created" {
		t.Fatalf("worker state = %s, want created", st)
	}
	// Dependency order: db before web.
	var starts []string
	for _, c := range env.fake.Calls() {
		if strings.HasPrefix(c, "StartContainer:") {
			starts = append(starts, c)
		}
	}
	dbID := containerIDFor(t, env, "app-1", "db")
	webID := containerIDFor(t, env, "app-1", "web")
	if len(starts) != 2 || !strings.HasSuffix(starts[0], dbID) || !strings.HasSuffix(starts[1], webID) {
		t.Fatalf("start order = %v, want db then web", starts)
	}
}

func TestStart_DependencyOrderAndHealth(t *testing.T) {
	env := newTestEngine(t)
	req := depReq("app-1", false)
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
`
	createAndWait(t, env, req)
	op, err := env.e.Start(context.Background(), "app-1", "")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	// The start waits for db to become healthy; make it so.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if id := containerIDFor(t, env, "app-1", "db"); id != "" {
			env.fake.SetHealth(id, "healthy")
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("db container never appeared")
		}
		time.Sleep(5 * time.Millisecond)
	}
	waitForOpAdvancing(t, env, op.ID)
	var starts []string
	for _, c := range env.fake.Calls() {
		if strings.HasPrefix(c, "StartContainer:") {
			starts = append(starts, c)
		}
	}
	dbID := containerIDFor(t, env, "app-1", "db")
	webID := containerIDFor(t, env, "app-1", "web")
	if len(starts) != 2 || !strings.HasSuffix(starts[0], dbID) || !strings.HasSuffix(starts[1], webID) {
		t.Fatalf("start order = %v, want db then web", starts)
	}
}

func TestStart_MissingContainersRecreated(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, happyReq())
	cs, err := env.fake.ListContainers(context.Background(), map[string]string{deploymentLabel: "app-1"})
	if err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	for _, c := range cs {
		if err := env.fake.RemoveContainer(context.Background(), c.ID, true); err != nil {
			t.Fatalf("RemoveContainer: %v", err)
		}
	}
	op := startAndWait(t, env, "app-1", "")
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op.State)
	}
	cs, err = env.fake.ListContainers(context.Background(), map[string]string{deploymentLabel: "app-1"})
	if err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	if len(cs) != 2 {
		t.Fatalf("containers = %d, want 2", len(cs))
	}
	for _, c := range cs {
		if c.State != "running" {
			t.Fatalf("container %s state = %s, want running", c.ID, c.State)
		}
	}
}

func TestStart_RunsEveryStartHookOnly(t *testing.T) {
	env := newTestEngine(t)
	req := depReq("app-1", false)
	req.PostDeploy = []apitypes.PostDeployStep{
		{Service: "web", Script: "echo once", OnFailure: "fail_deployment"},
		{Service: "web", Script: "echo every", Run: "every_start", OnFailure: "fail_deployment"},
	}
	createAndWait(t, env, req)
	startAndWait(t, env, "app-1", "")
	if n := execCount(env, "echo once"); n != 1 {
		t.Fatalf("once hook ran %d times, want 1", n)
	}
	if n := execCount(env, "echo every"); n != 1 {
		t.Fatalf("every_start hook ran %d times, want 1", n)
	}
	stopAndWait(t, env, "app-1", "", 0)
	startAndWait(t, env, "app-1", "")
	if n := execCount(env, "echo once"); n != 1 {
		t.Fatalf("once hook ran %d times after restart, want 1", n)
	}
	if n := execCount(env, "echo every"); n != 2 {
		t.Fatalf("every_start hook ran %d times after restart, want 2", n)
	}
}

func TestStart_UnknownServiceIs404(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, happyReq())
	_, err := env.e.Start(context.Background(), "app-1", "nope")
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.NotFound {
		t.Fatalf("err = %v, want not_found", err)
	}
	if ae.Details["parameter"] != "service" {
		t.Fatalf("parameter = %v, want service", ae.Details["parameter"])
	}
}

func TestStop_StopsReverseDependencyOrder(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, depComposeReq("app-1", true))
	op := stopAndWait(t, env, "app-1", "", 0)
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op.State)
	}
	var stops []string
	for _, c := range env.fake.Calls() {
		if strings.HasPrefix(c, "StopContainer:") {
			stops = append(stops, c)
		}
	}
	dbID := containerIDFor(t, env, "app-1", "db")
	webID := containerIDFor(t, env, "app-1", "web")
	workerID := containerIDFor(t, env, "app-1", "worker")
	if len(stops) != 3 {
		t.Fatalf("stops = %v, want 3", stops)
	}
	// Reverse dependency order: worker, web, db (plan order db, web, worker).
	if !strings.HasSuffix(stops[0], workerID) || !strings.HasSuffix(stops[1], webID) || !strings.HasSuffix(stops[2], dbID) {
		t.Fatalf("stop order = %v, want worker, web, db", stops)
	}
}

func TestStop_SingleServiceViaServiceParam(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, depComposeReq("app-1", true))
	op := stopAndWait(t, env, "app-1", "web", 0)
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op.State)
	}
	if st := containerState(t, env, "app-1", "web"); st != "exited" {
		t.Fatalf("web state = %s, want exited", st)
	}
	if st := containerState(t, env, "app-1", "db"); st != "running" {
		t.Fatalf("db state = %s, want running", st)
	}
	if st := containerState(t, env, "app-1", "worker"); st != "running" {
		t.Fatalf("worker state = %s, want running", st)
	}
}

func TestStop_FreesMemoryInLedger(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, happyReq())
	snap, err := env.ledger.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Committed.RunningMemoryBytes != 2<<30 {
		t.Fatalf("running memory = %d, want 2 GiB", snap.Committed.RunningMemoryBytes)
	}
	stopAndWait(t, env, "app-1", "", 0)
	snap, err = env.ledger.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Committed.RunningMemoryBytes != 0 {
		t.Fatalf("running memory = %d, want 0", snap.Committed.RunningMemoryBytes)
	}
}

func TestStop_KeepsPortsAndDisk(t *testing.T) {
	env := newTestEngine(t)
	req := depReq("app-1", true)
	quota := int64(1 << 30)
	req.Volumes = map[string]apitypes.VolumeOverlay{"pgdata": {QuotaBytes: &quota}}
	createAndWait(t, env, req)
	stopAndWait(t, env, "app-1", "", 0)

	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	if dep.State != apitypes.StateStopped {
		t.Fatalf("deployment state = %s, want stopped", dep.State)
	}
	allocs, err := env.alloc.ForDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("ForDeployment: %v", err)
	}
	if len(allocs) != 2 {
		t.Fatalf("port allocations = %d, want 2", len(allocs))
	}
	snap, err := env.ledger.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Committed.DiskStoppedBytes != 1<<30 {
		t.Fatalf("stopped disk = %d, want 1 GiB", snap.Committed.DiskStoppedBytes)
	}
}

func TestStop_TimeoutS300MaxAccepted_301Rejected(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, happyReq())
	op := stopAndWait(t, env, "app-1", "", 300)
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op.State)
	}
	_, err := env.e.Stop(context.Background(), "app-1", "", 301)
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.InvalidRequest {
		t.Fatalf("err = %v, want invalid_request", err)
	}
	if ae.Details["parameter"] != "timeout_s" {
		t.Fatalf("parameter = %v, want timeout_s", ae.Details["parameter"])
	}
}

func TestStop_UsesGracePeriodFromSpecUnlessOverride(t *testing.T) {
	env := newTestEngine(t)
	req := depReq("app-1", true)
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    stop_grace_period: 1m30s
  db:
    image: docker.io/library/postgres:16
`
	createAndWait(t, env, req)
	stopAndWait(t, env, "app-1", "", 0)
	webID := containerIDFor(t, env, "app-1", "web")
	if got := env.fake.StopTimeouts()[webID]; got != 90 {
		t.Fatalf("stop timeout = %d, want 90 (grace period)", got)
	}

	req2 := depReq("app-2", true)
	req2.Compose = req.Compose
	createAndWait(t, env, req2)
	stopAndWait(t, env, "app-2", "", 30)
	webID2 := containerIDFor(t, env, "app-2", "web")
	if got := env.fake.StopTimeouts()[webID2]; got != 30 {
		t.Fatalf("stop timeout = %d, want 30 (request override)", got)
	}

	req3 := depReq("app-3", true)
	createAndWait(t, env, req3)
	stopAndWait(t, env, "app-3", "", 0)
	webID3 := containerIDFor(t, env, "app-3", "web")
	if got := env.fake.StopTimeouts()[webID3]; got != 10 {
		t.Fatalf("stop timeout = %d, want 10 (default)", got)
	}
}

func TestStop_AlreadyStoppedNoop(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, depReq("app-1", false))
	before := len(env.fake.Calls())
	op := stopAndWait(t, env, "app-1", "", 0)
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op.State)
	}
	for _, c := range env.fake.Calls()[before:] {
		if strings.HasPrefix(c, "StopContainer:") {
			t.Fatalf("no-op stop made podman calls: %v", c)
		}
	}
}

func TestRestart_StopThenStart(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, happyReq())
	before := len(env.fake.Calls())
	op := restartAndWait(t, env, "app-1", "")
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op.State)
	}
	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	if dep.State != apitypes.StateRunning {
		t.Fatalf("deployment state = %s, want running", dep.State)
	}
	var calls []string
	for _, c := range env.fake.Calls()[before:] {
		if strings.HasPrefix(c, "StopContainer:") || strings.HasPrefix(c, "StartContainer:") {
			calls = append(calls, c)
		}
	}
	if len(calls) != 4 {
		t.Fatalf("calls = %v, want stop then start", calls)
	}
	if !strings.HasPrefix(calls[0], "StopContainer:") || !strings.HasPrefix(calls[2], "StartContainer:") {
		t.Fatalf("calls = %v, want stop then start", calls)
	}
}

func TestRestart_FailedStartLeavesStoppedWithError(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, happyReq())
	env.fake.FailOnce("StartContainer", errors.New("boom"))
	op := restartAndWait(t, env, "app-1", "")
	if op.State != apitypes.OpFailed {
		t.Fatalf("op state = %s, want failed", op.State)
	}
	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	if dep.State != apitypes.StateStopped {
		t.Fatalf("deployment state = %s, want stopped", dep.State)
	}
	if dep.Desired != apitypes.StateStopped {
		t.Fatalf("desired = %s, want stopped", dep.Desired)
	}
	if len(dep.LastErrorJSON) == 0 || string(dep.LastErrorJSON) == "null" {
		t.Fatalf("deployment has no last_error")
	}
}
func TestLifecycle_SerializedPerDeployment(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, depReq("app-1", false))
	createAndWait(t, env, depReq("app-2", false))

	// Two starts on different ids run in parallel (both block in the
	// ready-grace wait until the clock advances).
	op1, err := env.e.Start(context.Background(), "app-1", "")
	if err != nil {
		t.Fatalf("Start app-1: %v", err)
	}
	op2, err := env.e.Start(context.Background(), "app-2", "")
	if err != nil {
		t.Fatalf("Start app-2: %v", err)
	}

	// A second mutating request on the same id while one is in flight
	// is 409 operation_in_progress with the running op id.
	_, err = env.e.Stop(context.Background(), "app-1", "", 0)
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.OperationInProgress {
		t.Fatalf("err = %v, want operation_in_progress", err)
	}
	if ae.Details["operation_id"] != op1.ID {
		t.Fatalf("operation_id = %v, want %s", ae.Details["operation_id"], op1.ID)
	}

	waitForOpAdvancing(t, env, op1.ID)
	waitForOpAdvancing(t, env, op2.ID)

	// After the in-flight op finished, the same id accepts the next
	// mutating request.
	op3 := stopAndWait(t, env, "app-1", "", 0)
	if op3.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op3.State)
	}
}

func TestLifecycle_ConflictWithInFlightOperation(t *testing.T) {
	env := newTestEngine(t)
	// The create with start:true blocks in the ready-grace wait until
	// the clock advances, so the create op stays in flight.
	op, err := env.e.Create(context.Background(), happyReq())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	// Wait for the row to be persisted (the create is still in flight).
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := env.st.GetDeployment(context.Background(), "app-1"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("deployment row never persisted")
		}
		time.Sleep(5 * time.Millisecond)
	}
	_, err = env.e.Stop(context.Background(), "app-1", "", 0)
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.OperationInProgress {
		t.Fatalf("err = %v, want operation_in_progress", err)
	}
	if ae.Details["operation_id"] != op.ID {
		t.Fatalf("operation_id = %v, want %s", ae.Details["operation_id"], op.ID)
	}
	// Reads are unaffected while the operation is in flight.
	if _, err := env.st.GetDeployment(context.Background(), "app-1"); err != nil {
		t.Fatalf("GetDeployment during in-flight op: %v", err)
	}
	waitForOpAdvancing(t, env, op.ID)
}

func TestLifecycle_EventsEmitted(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, depReq("app-1", false))
	startAndWait(t, env, "app-1", "")
	stopAndWait(t, env, "app-1", "", 0)
	deleteAndWait(t, env, "app-1", DefaultDeleteOptions())

	events, err := env.st.EventsSince(context.Background(), 0, 100)
	if err != nil {
		t.Fatalf("EventsSince: %v", err)
	}
	var types []string
	for _, ev := range events {
		types = append(types, ev.Type)
	}
	joined := strings.Join(types, ",")
	for _, want := range []string{
		apitypes.EventOperationFinished,
		apitypes.EventDeploymentStateChanged,
		apitypes.EventDeploymentDeleted,
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("events = %v, missing %s", types, want)
		}
	}
	// state_changed carries the new state; deleted carries the id.
	var sawRunning, sawStopped bool
	for _, ev := range events {
		if ev.Type != apitypes.EventDeploymentStateChanged {
			continue
		}
		var data map[string]any
		if err := json.Unmarshal(ev.DataJSON, &data); err != nil {
			t.Fatalf("decode event data: %v", err)
		}
		if data["state"] == "running" {
			sawRunning = true
		}
		if data["state"] == "stopped" {
			sawStopped = true
		}
	}
	if !sawRunning || !sawStopped {
		t.Fatalf("state_changed events missing running/stopped: %v", types)
	}
}

func TestLifecycle_StartRunsEveryStartHooksAndOnceHooksFirstTime(t *testing.T) {
	env := newTestEngine(t)
	req := depReq("app-1", false)
	req.PostDeploy = []apitypes.PostDeployStep{
		{Service: "web", Script: "echo once", OnFailure: "fail_deployment"},
		{Service: "web", Script: "echo every", Run: "every_start", OnFailure: "fail_deployment"},
	}
	createAndWait(t, env, req)
	startAndWait(t, env, "app-1", "")
	ran, err := env.st.HookRan(context.Background(), "app-1", hookKey("web", "echo once"))
	if err != nil {
		t.Fatalf("HookRan: %v", err)
	}
	if !ran {
		t.Fatalf("once hook not recorded in hook_runs")
	}
	stopAndWait(t, env, "app-1", "", 0)
	startAndWait(t, env, "app-1", "")
	if n := execCount(env, "echo once"); n != 1 {
		t.Fatalf("once hook ran %d times, want 1", n)
	}
	if n := execCount(env, "echo every"); n != 2 {
		t.Fatalf("every_start hook ran %d times, want 2", n)
	}
}
