// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/ports"
	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// envReq is happyReq over a compose that interpolates APP_ENV into
// web, so an env change shows up in the container spec.
func envReq(id string, start bool, appEnv string) apitypes.DeploymentRequest {
	req := depReq(id, start)
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    ports:
      - "8080"
      - "9000/udp"
    environment:
      APP_ENV: ${APP_ENV}
  db:
    image: docker.io/library/postgres:16
    volumes:
      - pgdata:/var/lib/postgresql/data
volumes:
  pgdata: {}
`
	req.Env = map[string]string{"APP_ENV": appEnv}
	return req
}

// updateAndWait runs Update and waits for the operation.
func updateAndWait(t *testing.T, env *testEnv, depID string, req apitypes.DeploymentRequest, opts UpdateOptions) state.Operation {
	t.Helper()
	op, err := env.e.Update(context.Background(), depID, req, opts)
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	return waitForOpAdvancing(t, env, op.ID)
}

// patchAndWait runs Patch and waits for the operation.
func patchAndWait(t *testing.T, env *testEnv, depID string, p apitypes.DeploymentPatch) state.Operation {
	t.Helper()
	op, err := env.e.Patch(context.Background(), depID, p)
	if err != nil {
		t.Fatalf("Patch: %v", err)
	}
	return waitForOpAdvancing(t, env, op.ID)
}

// redeployAndWait runs Redeploy and waits for the operation.
func redeployAndWait(t *testing.T, env *testEnv, depID, service string, pull bool) state.Operation {
	t.Helper()
	op, err := env.e.Redeploy(context.Background(), depID, service, pull)
	if err != nil {
		t.Fatalf("Redeploy: %v", err)
	}
	return waitForOpAdvancing(t, env, op.ID)
}

// callsAfter returns the fake calls recorded after the create.
func callsAfter(env *testEnv, before int) []string {
	return env.fake.Calls()[before:]
}

func TestUpdate_HappyPath(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	env.fake.SetVolumeMarker("scagent-app-1-pgdata", "data-1")
	before := len(env.fake.Calls())
	oldWebID := containerIDFor(t, env, "app-1", "web")

	op := updateAndWait(t, env, "app-1", envReq("app-1", true, "dev"), UpdateOptions{})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op.State)
	}
	res := resultDeployment(t, op)
	if res.Revision != 2 {
		t.Fatalf("result revision = %d, want 2", res.Revision)
	}
	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	if dep.Revision != 2 {
		t.Fatalf("deployment revision = %d, want 2", dep.Revision)
	}
	// Only web was recreated; db kept running.
	var removed, created []string
	for _, c := range callsAfter(env, before) {
		if strings.HasPrefix(c, "RemoveContainer:") {
			removed = append(removed, c)
		}
		if strings.HasPrefix(c, "CreateContainer:") {
			created = append(created, c)
		}
	}
	if len(removed) != 1 || !strings.HasSuffix(removed[0], oldWebID) {
		t.Fatalf("removed = %v, want only old web %s", removed, oldWebID)
	}
	if len(created) != 1 || !strings.HasSuffix(created[0], "scagent-app-1-web-1") {
		t.Fatalf("created = %v, want only web (same name)", created)
	}
	if st := containerState(t, env, "app-1", "db"); st != "running" {
		t.Fatalf("db state = %s, want running", st)
	}
	// Volume data survived.
	if m := env.fake.VolumeMarker("scagent-app-1-pgdata"); m != "data-1" {
		t.Fatalf("volume marker = %q, want data-1", m)
	}
}

func TestUpdate_IdenticalSpecIsNoop(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	before := len(env.fake.Calls())
	op := updateAndWait(t, env, "app-1", envReq("app-1", true, "prod"), UpdateOptions{})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op.State)
	}
	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	if dep.Revision != 1 {
		t.Fatalf("revision = %d, want 1 (no bump)", dep.Revision)
	}
	if len(callsAfter(env, before)) != 0 {
		t.Fatalf("no-op update made podman calls: %v", callsAfter(env, before))
	}
}

func TestUpdate_IDMismatch400(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, happyReq())
	req := envReq("other", true, "prod")
	_, err := env.e.Update(context.Background(), "app-1", req, UpdateOptions{})
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.IDMismatch {
		t.Fatalf("err = %v, want id_mismatch", err)
	}
	if ae.Details["parameter"] != "deployment_id" {
		t.Fatalf("parameter = %v, want deployment_id", ae.Details["parameter"])
	}
}

func TestUpdate_RestoreFromInBodyRejected(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, happyReq())
	req := envReq("app-1", true, "prod")
	req.RestoreFrom = &apitypes.RestoreFrom{BackupID: "2026-09-21T00-00-00Z"}
	_, err := env.e.Update(context.Background(), "app-1", req, UpdateOptions{})
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.InvalidRequest {
		t.Fatalf("err = %v, want invalid_request", err)
	}
	if ae.Details["parameter"] != "restore_from" {
		t.Fatalf("parameter = %v, want restore_from", ae.Details["parameter"])
	}
}

func TestUpdate_OperationKindIsDeploymentUpdate(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	op := updateAndWait(t, env, "app-1", envReq("app-1", true, "dev"), UpdateOptions{})
	if op.Kind != apitypes.OpDeploymentUpdate {
		t.Fatalf("kind = %s, want deployment.update", op.Kind)
	}
}

func TestUpdate_StoppedDeploymentStaysStopped(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", false, "prod"))
	op := updateAndWait(t, env, "app-1", envReq("app-1", false, "dev"), UpdateOptions{})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op.State)
	}
	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	if dep.State != apitypes.StateStopped || dep.Desired != apitypes.StateStopped {
		t.Fatalf("state/desired = %s/%s, want stopped/stopped", dep.State, dep.Desired)
	}
	if st := containerState(t, env, "app-1", "web"); st != "created" {
		t.Fatalf("web state = %s, want created (not started)", st)
	}
}

func TestUpdate_CapacityDeltaChecked(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, happyReq()) // app-1 running, 2 GiB
	big := depReq("app-2", true)
	budget := int64(4 << 30)
	big.Resources = &apitypes.Resources{MemoryBytes: &budget}
	big.Services = map[string]apitypes.ServiceOverlay{}
	createAndWait(t, env, big) // app-2 running, 4 GiB; 1.5 GiB free

	// Grow app-1 to 4 GiB: the delta (2 GiB) does not fit.
	req := envReq("app-1", true, "dev")
	grow := int64(4 << 30)
	req.Resources = &apitypes.Resources{MemoryBytes: &grow}
	req.Services = map[string]apitypes.ServiceOverlay{}
	op := updateAndWait(t, env, "app-1", req, UpdateOptions{})
	ed := opError(t, op)
	if ed.Code != apierr.InsufficientCapacity {
		t.Fatalf("code = %s, want insufficient_capacity", ed.Code)
	}
	if ed.Details["resource"] != "memory" {
		t.Fatalf("resource = %v, want memory", ed.Details["resource"])
	}
	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	if dep.Revision != 1 {
		t.Fatalf("revision = %d, want 1 (unchanged)", dep.Revision)
	}
}

func TestUpdate_ValidationFailureNoSideEffects(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	before := len(env.fake.Calls())

	// policy_violation: privileged container.
	req := envReq("app-1", true, "dev")
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    privileged: true
  db:
    image: docker.io/library/postgres:16
`
	op := updateAndWait(t, env, "app-1", req, UpdateOptions{})
	ed := opError(t, op)
	if ed.Code != apierr.PolicyViolation {
		t.Fatalf("code = %s, want policy_violation", ed.Code)
	}
	dep, _ := env.st.GetDeployment(context.Background(), "app-1")
	if dep.Revision != 1 {
		t.Fatalf("revision = %d, want 1", dep.Revision)
	}
	if len(callsAfter(env, before)) != 0 {
		t.Fatalf("validation failure made podman calls: %v", callsAfter(env, before))
	}

	// invalid_compose.
	req2 := envReq("app-1", true, "dev")
	req2.Compose = "services: [not valid"
	op2 := updateAndWait(t, env, "app-1", req2, UpdateOptions{})
	ed2 := opError(t, op2)
	if ed2.Code != apierr.InvalidCompose {
		t.Fatalf("code = %s, want invalid_compose", ed2.Code)
	}

	// image_pull_failed naming the image.
	req3 := envReq("app-1", true, "dev")
	req3.Compose = `services:
  web:
    image: ghcr.io/acme/web:9.9
`
	env.fake.FailOn("PullImage", errors.New("registry down"))
	op3 := updateAndWait(t, env, "app-1", req3, UpdateOptions{})
	ed3 := opError(t, op3)
	if ed3.Code != apierr.ImagePullFailed {
		t.Fatalf("code = %s, want image_pull_failed", ed3.Code)
	}
	if ed3.Details["image"] != "ghcr.io/acme/web:9.9" {
		t.Fatalf("image = %v, want ghcr.io/acme/web:9.9", ed3.Details["image"])
	}
	dep3, _ := env.st.GetDeployment(context.Background(), "app-1")
	if dep3.Revision != 1 {
		t.Fatalf("revision = %d, want 1 (rolled back)", dep3.Revision)
	}
}

func TestUpdate_RemovedVolumeKeptAndReportedOrphaned(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	req := envReq("app-1", true, "dev")
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    ports:
      - "8080"
      - "9000/udp"
    environment:
      APP_ENV: ${APP_ENV}
  db:
    image: docker.io/library/postgres:16
`
	op := updateAndWait(t, env, "app-1", req, UpdateOptions{})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op.State)
	}
	_, _, vols, _ := env.fake.Counts()
	if vols != 1 {
		t.Fatalf("volumes = %d, want 1 (orphaned kept)", vols)
	}
	// The apply step detail reports the orphan.
	var steps []apitypes.OpStep
	if err := json.Unmarshal(op.ProgressJSON, &steps); err != nil {
		t.Fatalf("decode progress: %v", err)
	}
	found := false
	for _, st := range steps {
		if st.Name == stepApply && strings.Contains(st.Detail, "orphaned") {
			found = true
		}
	}
	if !found {
		t.Fatalf("apply step does not report the orphan: %+v", steps)
	}
}

func TestUpdate_PruneVolumesTrueRemovesOrphanedVolumeAfterSuccess(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	req := envReq("app-1", true, "dev")
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    ports:
      - "8080"
      - "9000/udp"
    environment:
      APP_ENV: ${APP_ENV}
  db:
    image: docker.io/library/postgres:16
`
	op := updateAndWait(t, env, "app-1", req, UpdateOptions{PruneVolumes: true})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op.State)
	}
	_, _, vols, _ := env.fake.Counts()
	if vols != 0 {
		t.Fatalf("volumes = %d, want 0 (pruned)", vols)
	}
}

func TestUpdate_PruneVolumesNotAppliedWhenUpdateFails(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	req := envReq("app-1", true, "dev")
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    ports:
      - "8080"
      - "9000/udp"
    environment:
      APP_ENV: ${APP_ENV}
  db:
    image: docker.io/library/postgres:16
`
	env.fake.FailOnce("CreateContainer", errors.New("boom"))
	op := updateAndWait(t, env, "app-1", req, UpdateOptions{PruneVolumes: true})
	if op.State != apitypes.OpFailed {
		t.Fatalf("op state = %s, want failed", op.State)
	}
	_, _, vols, _ := env.fake.Counts()
	if vols != 1 {
		t.Fatalf("volumes = %d, want 1 (orphan kept after failed update)", vols)
	}
}

func TestUpdate_PortsStableForUnchangedKeys(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	before, err := env.alloc.ForDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("ForDeployment: %v", err)
	}
	op := updateAndWait(t, env, "app-1", envReq("app-1", true, "dev"), UpdateOptions{})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op.State)
	}
	after, err := env.alloc.ForDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("ForDeployment: %v", err)
	}
	for k, hp := range before {
		if after[k] != hp {
			t.Fatalf("host port for %+v changed: %d -> %d", k, hp, after[k])
		}
	}
}

func TestUpdate_NewPortAllocatedRemovedPortReleased(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	req := envReq("app-1", true, "dev")
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    ports:
      - "8080"
      - "9000/udp"
      - "7000"
    environment:
      APP_ENV: ${APP_ENV}
  db:
    image: docker.io/library/postgres:16
`
	op := updateAndWait(t, env, "app-1", req, UpdateOptions{})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op.State)
	}
	allocs, err := env.alloc.ForDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("ForDeployment: %v", err)
	}
	if _, ok := allocs[portsKeyOf("web", 7000, "tcp")]; !ok {
		t.Fatalf("new port 7000 not allocated: %v", allocs)
	}
	// Remove 9000/udp in a second update.
	req2 := envReq("app-1", true, "dev")
	req2.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    ports:
      - "8080"
      - "7000"
    environment:
      APP_ENV: ${APP_ENV}
  db:
    image: docker.io/library/postgres:16
`
	op2 := updateAndWait(t, env, "app-1", req2, UpdateOptions{})
	if op2.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op2.State)
	}
	allocs2, err := env.alloc.ForDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("ForDeployment: %v", err)
	}
	if _, ok := allocs2[portsKeyOf("web", 9000, "udp")]; ok {
		t.Fatalf("removed port 9000/udp still allocated: %v", allocs2)
	}
	// ports_changed emitted.
	events, err := env.st.EventsSince(context.Background(), 0, 100)
	if err != nil {
		t.Fatalf("EventsSince: %v", err)
	}
	var saw bool
	for _, ev := range events {
		if ev.Type == apitypes.EventDeploymentPortsChanged {
			saw = true
		}
	}
	if !saw {
		t.Fatalf("no deployment.ports_changed event")
	}
}

func TestUpdate_FailureRollsBackToPreviousRevision(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	oldWebID := containerIDFor(t, env, "app-1", "web")
	env.fake.FailOnce("CreateContainer", errors.New("boom"))

	op := updateAndWait(t, env, "app-1", envReq("app-1", true, "dev"), UpdateOptions{})
	if op.State != apitypes.OpFailed {
		t.Fatalf("op state = %s, want failed", op.State)
	}
	ed := opError(t, op)
	if ed.Details["rolled_back"] != true {
		t.Fatalf("details.rolled_back = %v, want true", ed.Details["rolled_back"])
	}
	var res map[string]any
	if err := json.Unmarshal(op.ResultJSON, &res); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if res["rolled_back"] != true {
		t.Fatalf("result = %v, want {rolled_back: true}", res)
	}
	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	if dep.Revision != 1 {
		t.Fatalf("revision = %d, want 1 (rolled back)", dep.Revision)
	}
	// The old container spec is restored and running.
	newWebID := containerIDFor(t, env, "app-1", "web")
	if newWebID == "" || newWebID == oldWebID {
		t.Fatalf("web container not recreated on rollback (old %s new %s)", oldWebID, newWebID)
	}
	if st := containerState(t, env, "app-1", "web"); st != "running" {
		t.Fatalf("web state = %s, want running", st)
	}
}

func TestUpdate_RollbackFailureRecordedOnDeployment(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	env.fake.FailOn("CreateContainer", errors.New("boom"))

	op := updateAndWait(t, env, "app-1", envReq("app-1", true, "dev"), UpdateOptions{})
	if op.State != apitypes.OpFailed {
		t.Fatalf("op state = %s, want failed", op.State)
	}
	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	if dep.State != apitypes.StateFailed {
		t.Fatalf("state = %s, want failed", dep.State)
	}
	var le apitypes.ErrorDetail
	if err := json.Unmarshal(dep.LastErrorJSON, &le); err != nil {
		t.Fatalf("decode last_error: %v", err)
	}
	if le.Details["rollback_failed"] != true {
		t.Fatalf("last_error.details.rollback_failed = %v, want true", le.Details["rollback_failed"])
	}
	// A state_changed event was emitted.
	events, err := env.st.EventsSince(context.Background(), 0, 100)
	if err != nil {
		t.Fatalf("EventsSince: %v", err)
	}
	var saw bool
	for _, ev := range events {
		if ev.Type == apitypes.EventDeploymentStateChanged {
			saw = true
		}
	}
	if !saw {
		t.Fatalf("no state_changed event on rollback failure")
	}
}

func TestUpdate_WhileInFlight409(t *testing.T) {
	env := newTestEngine(t)
	op, err := env.e.Create(context.Background(), happyReq())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	_, err = env.e.Update(context.Background(), "app-1", envReq("app-1", true, "dev"), UpdateOptions{})
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.OperationInProgress {
		t.Fatalf("err = %v, want operation_in_progress", err)
	}
	if ae.Details["operation_id"] != op.ID {
		t.Fatalf("operation_id = %v, want %s", ae.Details["operation_id"], op.ID)
	}
	waitForOpAdvancing(t, env, op.ID)
}

// depCompose is envReq's compose with web depending on db and db
// interpolating DB_POOL, so a db env change recreates db and must stop
// and restart web around it.
const depCompose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    depends_on:
      db:
        condition: service_started
    environment:
      APP_ENV: ${APP_ENV}
  db:
    image: docker.io/library/postgres:16
    environment:
      DB_POOL: ${DB_POOL}
`

func TestUpdate_DependentStoppedAndRestartedAroundRecreate(t *testing.T) {
	env := newTestEngine(t)
	req := envReq("app-1", true, "prod")
	req.Compose = depCompose
	req.Env = map[string]string{"APP_ENV": "prod", "DB_POOL": "10"}
	createAndWait(t, env, req)
	before := len(env.fake.Calls())
	oldWebID := containerIDFor(t, env, "app-1", "web")
	oldDBID := containerIDFor(t, env, "app-1", "db")
	req2 := envReq("app-1", true, "prod")
	req2.Compose = depCompose
	req2.Env = map[string]string{"APP_ENV": "prod", "DB_POOL": "20"}
	op := updateAndWait(t, env, "app-1", req2, UpdateOptions{})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded (error %s)", op.State, op.ErrorJSON)
	}
	calls := callsAfter(env, before)
	var stops, starts, removes []string
	for _, c := range calls {
		if strings.HasPrefix(c, "StopContainer:") {
			stops = append(stops, c)
		}
		if strings.HasPrefix(c, "StartContainer:") {
			starts = append(starts, c)
		}
		if strings.HasPrefix(c, "RemoveContainer:") {
			removes = append(removes, c)
		}
	}
	// db recreated; web (dependent) stopped before and restarted after.
	if len(removes) != 1 || !strings.HasSuffix(removes[0], oldDBID) {
		t.Fatalf("removed = %v, want only old db %s", removes, oldDBID)
	}
	if len(stops) != 2 || !strings.HasSuffix(stops[0], oldWebID) || !strings.HasSuffix(stops[1], oldDBID) {
		t.Fatalf("stops = %v, want web %s then db %s (dependent first)", stops, oldWebID, oldDBID)
	}
	if len(starts) != 2 {
		t.Fatalf("starts = %v, want web %s and the new db", starts, oldWebID)
	}
	if st := containerState(t, env, "app-1", "web"); st != "running" {
		t.Fatalf("web state = %s, want running", st)
	}
	if st := containerState(t, env, "app-1", "db"); st != "running" {
		t.Fatalf("db state = %s, want running", st)
	}
}

// portsKeyOf builds a ports.Key for allocation lookups.
func portsKeyOf(service string, port int, proto string) ports.Key {
	return ports.Key{Service: service, ContainerPort: port, Protocol: proto}
}
