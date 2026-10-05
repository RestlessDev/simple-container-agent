// SPDX-License-Identifier: Apache-2.0

package deployments

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/engine"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func TestStart_202WithOperationAndLocation(t *testing.T) {
	env := newTestEnv(t)
	status, hdr, body := env.doFull(env.signer(), "POST", "/v1/deployments/app-1/start", nil)
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, body)
	}
	if loc := hdr.Get("Location"); loc != "/v1/operations/"+opID("s") {
		t.Fatalf("Location: got %q, want /v1/operations/%s", loc, opID("s"))
	}
	var op apitypes.Operation
	if err := json.Unmarshal([]byte(body), &op); err != nil {
		t.Fatalf("decode operation: %v", err)
	}
	if op.Kind != apitypes.OpDeploymentStart {
		t.Fatalf("kind: got %q, want %q", op.Kind, apitypes.OpDeploymentStart)
	}
	if op.DeploymentID != "app-1" {
		t.Fatalf("deployment_id: got %q, want app-1", op.DeploymentID)
	}
}

func TestStart_NotFound404(t *testing.T) {
	env := newTestEnv(t)
	env.eng.startFn = func(ctx context.Context, id, service string) (apitypes.Operation, error) {
		return apitypes.Operation{}, apierr.NewCode(apierr.NotFound, "deployment not found")
	}
	status, body := env.do(env.signer(), "POST", "/v1/deployments/app-1/start", nil)
	assertError(t, status, body, wantErr{status: http.StatusNotFound, code: apierr.NotFound})
}

func TestStart_CapacityError409(t *testing.T) {
	env := newTestEnv(t)
	env.eng.startFn = func(ctx context.Context, id, service string) (apitypes.Operation, error) {
		return apitypes.Operation{}, apierr.NewCode(apierr.InsufficientCapacity, "no capacity").
			WithDetails("resource", "memory").
			WithDetails("required", int64(2147483648)).
			WithDetails("available", int64(1073741824)).
			WithDetails("running_deployments", []string{"app-a1", "app-b2"})
	}
	status, body := env.do(env.signer(), "POST", "/v1/deployments/app-1/start", nil)
	if status != http.StatusConflict {
		t.Fatalf("status: got %d, want 409 (body %s)", status, body)
	}
	var eb apitypes.ErrorBody
	if err := json.Unmarshal([]byte(body), &eb); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if eb.Error.Code != apierr.InsufficientCapacity {
		t.Fatalf("code: got %q, want %q", eb.Error.Code, apierr.InsufficientCapacity)
	}
	for _, k := range []string{"resource", "required", "available", "running_deployments"} {
		if _, ok := eb.Error.Details[k]; !ok {
			t.Errorf("missing details.%s: %v", k, eb.Error.Details)
		}
	}
}

func TestStart_HostDiskLow409(t *testing.T) {
	env := newTestEnv(t)
	env.eng.startFn = func(ctx context.Context, id, service string) (apitypes.Operation, error) {
		return apitypes.Operation{}, apierr.NewCode(apierr.HostDiskLow, "host disk low")
	}
	status, body := env.do(env.signer(), "POST", "/v1/deployments/app-1/start", nil)
	assertError(t, status, body, wantErr{status: http.StatusConflict, code: apierr.HostDiskLow})
}

func TestStart_ServiceQueryForwarded(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.do(env.signer(), "POST", "/v1/deployments/app-1/start?service=web", nil)
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, body)
	}
	if env.eng.lastService != "web" {
		t.Fatalf("engine service: got %q, want web", env.eng.lastService)
	}
}

func TestStart_WaitTrueReturns200WithDeployment(t *testing.T) {
	env := newTestEnv(t)
	env.ops.waitFn = func(ctx context.Context, id string, max time.Duration) (apitypes.Operation, bool, error) {
		return apitypes.Operation{ID: id, State: apitypes.OpSucceeded, DeploymentID: "app-1"}, true, nil
	}
	status, body := env.do(env.signer(), "POST", "/v1/deployments/app-1/start?wait=true", nil)
	if status != http.StatusOK {
		t.Fatalf("status: got %d, want 200 (body %s)", status, body)
	}
	var dep apitypes.Deployment
	if err := json.Unmarshal([]byte(body), &dep); err != nil {
		t.Fatalf("decode deployment: %v", err)
	}
	if dep.DeploymentID != "app-1" {
		t.Fatalf("deployment_id: got %q, want app-1", dep.DeploymentID)
	}
}

func TestStart_NoopReturnsSucceededOperation(t *testing.T) {
	env := newTestEnv(t)
	env.eng.startFn = func(ctx context.Context, id, service string) (apitypes.Operation, error) {
		return apitypes.Operation{ID: opID("s"), Kind: apitypes.OpDeploymentStart,
			DeploymentID: id, State: apitypes.OpSucceeded}, nil
	}
	status, body := env.do(env.signer(), "POST", "/v1/deployments/app-1/start", nil)
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, body)
	}
	var op apitypes.Operation
	if err := json.Unmarshal([]byte(body), &op); err != nil {
		t.Fatalf("decode operation: %v", err)
	}
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("state: got %q, want %q", op.State, apitypes.OpSucceeded)
	}
}

func TestStart_NonEmptyBodyIsInvalidBody(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.do(env.signer(), "POST", "/v1/deployments/app-1/start", []byte(`{"pull":true}`))
	assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidBody})
}

func TestStop_BodyOptionalAndValidated(t *testing.T) {
	env := newTestEnv(t)

	// Empty body is valid and forwards timeout 0 (compose default).
	status, body := env.do(env.signer(), "POST", "/v1/deployments/app-1/stop", nil)
	if status != http.StatusAccepted {
		t.Fatalf("empty body: got %d, want 202 (body %s)", status, body)
	}
	if env.eng.lastTimeout != 0 {
		t.Fatalf("empty body timeout: got %d, want 0", env.eng.lastTimeout)
	}

	// {"timeout_s":30} is forwarded.
	status, body = env.do(env.signer(), "POST", "/v1/deployments/app-1/stop", []byte(`{"timeout_s":30}`))
	if status != http.StatusAccepted {
		t.Fatalf("timeout body: got %d, want 202 (body %s)", status, body)
	}
	if env.eng.lastTimeout != 30 {
		t.Fatalf("timeout: got %d, want 30", env.eng.lastTimeout)
	}

	// Content-Length: 0 is not invalid_body.
	req := env.signer().req("POST", "/v1/deployments/app-1/stop", nil)
	req.ContentLength = 0
	rr := httptest.NewRecorder()
	env.api.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("Content-Length 0: got %d, want 202 (body %s)", rr.Code, rr.Body.String())
	}

	// 0, negative and 301 are invalid_request with details.parameter.
	for _, bad := range []string{`{"timeout_s":0}`, `{"timeout_s":-5}`, `{"timeout_s":301}`} {
		status, body = env.do(env.signer(), "POST", "/v1/deployments/app-1/stop", []byte(bad))
		assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidRequest, param: "timeout_s"})
	}

	// An unknown field is invalid_body.
	status, body = env.do(env.signer(), "POST", "/v1/deployments/app-1/stop", []byte(`{"timeout_sec":30}`))
	assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidBody})
}

func TestStop_ServiceQueryForwarded(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.do(env.signer(), "POST", "/v1/deployments/app-1/stop?service=web", nil)
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, body)
	}
	if env.eng.lastService != "web" {
		t.Fatalf("engine service: got %q, want web", env.eng.lastService)
	}
}

func TestRestart_202(t *testing.T) {
	env := newTestEnv(t)
	status, hdr, body := env.doFull(env.signer(), "POST", "/v1/deployments/app-1/restart", nil)
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, body)
	}
	if loc := hdr.Get("Location"); loc != "/v1/operations/"+opID("rs") {
		t.Fatalf("Location: got %q, want /v1/operations/%s", loc, opID("rs"))
	}
	var op apitypes.Operation
	if err := json.Unmarshal([]byte(body), &op); err != nil {
		t.Fatalf("decode operation: %v", err)
	}
	if op.Kind != apitypes.OpDeploymentRestart {
		t.Fatalf("kind: got %q, want %q", op.Kind, apitypes.OpDeploymentRestart)
	}
}

func TestRestart_ServiceQueryForwarded(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.do(env.signer(), "POST", "/v1/deployments/app-1/restart?service=db", nil)
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, body)
	}
	if env.eng.lastService != "db" {
		t.Fatalf("engine service: got %q, want db", env.eng.lastService)
	}
}

func TestDelete_202ThenSecond404(t *testing.T) {
	env := newTestEnv(t)
	status, hdr, body := env.doFull(env.signer(), "DELETE", "/v1/deployments/app-1", nil)
	if status != http.StatusAccepted {
		t.Fatalf("first: got %d, want 202 (body %s)", status, body)
	}
	if loc := hdr.Get("Location"); loc != "/v1/operations/"+opID("d") {
		t.Fatalf("Location: got %q, want /v1/operations/%s", loc, opID("d"))
	}
	var op apitypes.Operation
	if err := json.Unmarshal([]byte(body), &op); err != nil {
		t.Fatalf("decode operation: %v", err)
	}
	if op.Kind != apitypes.OpDeploymentDelete {
		t.Fatalf("kind: got %q, want %q", op.Kind, apitypes.OpDeploymentDelete)
	}

	env.eng.deleteFn = func(ctx context.Context, id string, o engine.DeleteOptions) (apitypes.Operation, error) {
		return apitypes.Operation{}, apierr.NewCode(apierr.NotFound, "deployment not found")
	}
	status, body = env.do(env.signer(), "DELETE", "/v1/deployments/app-1", nil)
	assertError(t, status, body, wantErr{status: http.StatusNotFound, code: apierr.NotFound})
}

func TestDelete_PurgeVolumesDefaultsTrue(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.do(env.signer(), "DELETE", "/v1/deployments/app-1", nil)
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, body)
	}
	if !env.eng.lastDelete.PurgeVolumes {
		t.Fatal("engine DeleteOptions.PurgeVolumes: got false, want true (default)")
	}
}

func TestDelete_PurgeVolumesFalseForwarded(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.do(env.signer(), "DELETE", "/v1/deployments/app-1?purge_volumes=false", nil)
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, body)
	}
	if env.eng.lastDelete.PurgeVolumes {
		t.Fatal("engine DeleteOptions.PurgeVolumes: got true, want false")
	}
}

func TestDelete_PurgeVolumesInvalidValueIs400(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.do(env.signer(), "DELETE", "/v1/deployments/app-1?purge_volumes=maybe", nil)
	assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidRequest, param: "purge_volumes"})
}

func TestDelete_WaitTrueReturnsResultWithFreedBytesAndRemoved(t *testing.T) {
	env := newTestEnv(t)
	env.ops.waitFn = func(ctx context.Context, id string, max time.Duration) (apitypes.Operation, bool, error) {
		return apitypes.Operation{ID: id, State: apitypes.OpSucceeded, DeploymentID: "app-1",
			Result: json.RawMessage(`{"freed_bytes":734003200,"removed":{"containers":2,"networks":1,"volumes":1,"secrets":1,"images":2}}`)}, true, nil
	}
	status, body := env.do(env.signer(), "DELETE", "/v1/deployments/app-1?wait=true", nil)
	if status != http.StatusOK {
		t.Fatalf("status: got %d, want 200 (body %s)", status, body)
	}
	var op apitypes.Operation
	if err := json.Unmarshal([]byte(body), &op); err != nil {
		t.Fatalf("decode operation: %v", err)
	}
	var res apitypes.DeleteResult
	if err := json.Unmarshal(op.Result, &res); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if res.FreedBytes != 734003200 {
		t.Fatalf("freed_bytes: got %d, want 734003200", res.FreedBytes)
	}
	if res.Removed.Containers != 2 || res.Removed.Networks != 1 || res.Removed.Volumes != 1 {
		t.Fatalf("removed: got %+v", res.Removed)
	}
}

func TestDelete_WhileCreatingIs409OperationInProgress(t *testing.T) {
	env := newTestEnv(t)
	env.eng.deleteFn = func(ctx context.Context, id string, o engine.DeleteOptions) (apitypes.Operation, error) {
		return apitypes.Operation{}, apierr.NewCode(apierr.OperationInProgress, "operation in progress").
			WithDetails("operation_id", opID("c"))
	}
	status, body := env.do(env.signer(), "DELETE", "/v1/deployments/app-1", nil)
	if status != http.StatusConflict {
		t.Fatalf("status: got %d, want 409 (body %s)", status, body)
	}
	var eb apitypes.ErrorBody
	if err := json.Unmarshal([]byte(body), &eb); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if eb.Error.Code != apierr.OperationInProgress {
		t.Fatalf("code: got %q, want %q", eb.Error.Code, apierr.OperationInProgress)
	}
	if eb.Error.Details["operation_id"] != opID("c") {
		t.Fatalf("details.operation_id: got %v, want %q", eb.Error.Details["operation_id"], opID("c"))
	}
}

func TestDelete_OldPurgeBackupsParamRejected(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.do(env.signer(), "DELETE", "/v1/deployments/app-1?purge_backups=true", nil)
	assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidRequest, param: "purge_backups"})
}

func TestLifecycle_OperationInProgress409(t *testing.T) {
	env := newTestEnv(t)
	env.eng.startFn = func(ctx context.Context, id, service string) (apitypes.Operation, error) {
		return apitypes.Operation{}, apierr.NewCode(apierr.OperationInProgress, "operation in progress").
			WithDetails("operation_id", opID("x"))
	}
	status, body := env.do(env.signer(), "POST", "/v1/deployments/app-1/start", nil)
	assertError(t, status, body, wantErr{status: http.StatusConflict, code: apierr.OperationInProgress})
}

func TestLifecycle_ReadOnlyForbidden(t *testing.T) {
	env := newTestEnv(t)
	for _, tc := range []struct{ method, path string }{
		{"POST", "/v1/deployments/app-1/start"},
		{"POST", "/v1/deployments/app-1/stop"},
		{"POST", "/v1/deployments/app-1/restart"},
		{"DELETE", "/v1/deployments/app-1"},
		{"POST", "/v1/deployments/app-1/exec"},
	} {
		status, body := env.do(env.roSigner(), tc.method, tc.path, nil)
		assertError(t, status, body, wantErr{status: http.StatusForbidden, code: apierr.Forbidden})
	}
}

func TestLifecycle_UnsignedIs401(t *testing.T) {
	env := newTestEnv(t)
	for _, tc := range []struct{ method, path string }{
		{"POST", "/v1/deployments/app-1/start"},
		{"POST", "/v1/deployments/app-1/stop"},
		{"POST", "/v1/deployments/app-1/restart"},
		{"DELETE", "/v1/deployments/app-1"},
		{"POST", "/v1/deployments/app-1/exec"},
	} {
		rr := httptest.NewRecorder()
		env.api.Handler().ServeHTTP(rr, httptest.NewRequest(tc.method, tc.path, nil))
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s: got %d, want 401", tc.method, tc.path, rr.Code)
		}
	}
}

func TestLifecycle_IdempotencyKeyReplaysDelete(t *testing.T) {
	env := newTestEnv(t)
	send := func() (int, http.Header, string) {
		req := env.signer().req("DELETE", "/v1/deployments/app-1", nil)
		req.Header.Set("Idempotency-Key", "key-del-1")
		rr := httptest.NewRecorder()
		env.api.Handler().ServeHTTP(rr, req)
		return rr.Code, rr.Header(), rr.Body.String()
	}
	status1, hdr1, body1 := send()
	if status1 != http.StatusAccepted {
		t.Fatalf("first: got %d, want 202 (body %s)", status1, body1)
	}
	if hdr1.Get("Idempotent-Replayed") == "true" {
		t.Fatal("first call must not be a replay")
	}
	status2, hdr2, body2 := send()
	if status2 != http.StatusAccepted {
		t.Fatalf("second: got %d, want 202 (body %s)", status2, body2)
	}
	if hdr2.Get("Idempotent-Replayed") != "true" {
		t.Fatal("second call must be replayed")
	}
	if body2 != body1 {
		t.Fatalf("replay body differs:\nfirst:  %s\nsecond: %s", body1, body2)
	}
	if env.eng.deletes != 1 {
		t.Fatalf("engine Delete calls: got %d, want 1", env.eng.deletes)
	}
}
