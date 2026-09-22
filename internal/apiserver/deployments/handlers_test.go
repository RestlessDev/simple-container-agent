// SPDX-License-Identifier: Apache-2.0

package deployments

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/engine"
	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// assertGolden decodes the response body into v, re-marshals it
// indented, and compares against testdata/<name>.golden.
func assertGolden(t *testing.T, name string, body []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(body, v); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	got, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	testutil.Golden(t, name, append(got, '\n'))
}

// guideDeployment is the guide §11.1 response example (fixture
// deployment.json), as the StateReader would return it.
func guideDeployment() apitypes.Deployment {
	startedWeb := time.Date(2026, 9, 20, 15, 4, 20, 0, time.UTC)
	startedDB := time.Date(2026, 9, 20, 15, 4, 12, 0, time.UTC)
	return apitypes.Deployment{
		DeploymentID: "app-7f3a9c",
		State:        apitypes.StateRunning,
		Revision:     1,
		Services: map[string]apitypes.ServiceStatus{
			"web": {
				State:        apitypes.StateRunning,
				ContainerID:  "d0f631ca1ddba8db3bcfcb9e057cdc98d0379f1bee00e75a545147a27dadd982",
				Image:        "ghcr.io/acme/web:1.4",
				ImageDigest:  "sha256:a43c9bd24f792152f6ffdb375910e128c823cffed4a3762337fb6920d442f404",
				Health:       "healthy",
				RestartCount: 0,
				OOMKilled:    false,
				StartedAt:    &startedWeb,
			},
			"db": {
				State:        apitypes.StateRunning,
				ContainerID:  "9c0abe51c6e6655d81de2d044d4fb194931f058c0426c67c7285d8f5657ed64a",
				Image:        "docker.io/library/postgres:16",
				ImageDigest:  "sha256:26c2bbb3f3c6dcb4fa57bac179f9c022b5b1e6c45e589fea8b04c963c25591ad",
				Health:       "healthy",
				RestartCount: 0,
				OOMKilled:    false,
				StartedAt:    &startedDB,
			},
		},
		Ports: []apitypes.PortMapping{
			{
				Service: "web", ContainerPort: 8080, Protocol: "tcp", Kind: "http",
				HostIP: "10.77.0.7", HostPort: 20417,
				Hostnames: []string{"blog-7f3a.hosts.example.com", "blog.customer.com"},
				Groups:    []string{"default"},
			},
			{
				Service: "web", ContainerPort: 9000, Protocol: "udp", Kind: "udp",
				HostIP: "10.77.0.7", HostPort: 20418,
				Groups: []string{"default"},
			},
		},
		Hostnames: []string{"blog.customer.com", "www.customer.com"},
		Resources: &apitypes.Resources{
			MemoryBytes:    int64Ptr(2147483648),
			CPUMillicores:  int64Ptr(1500),
			DiskQuotaBytes: int64Ptr(10737418240),
		},
		Disk: &apitypes.DiskUsage{UsedBytes: 734003200, QuotaBytes: 10737418240},
		PostDeploy: []apitypes.PostDeployResult{
			{Service: "web", Status: "succeeded", ExitCode: intPtr(0)},
		},
		Env:       map[string]string{"APP_ENV": "***"},
		Labels:    map[string]string{"tenant": "acme"},
		Backup:    &apitypes.BackupStatus{Target: "b2-main", Schedule: "0 3 * * *"},
		CreatedAt: time.Date(2026, 9, 20, 15, 4, 5, 0, time.UTC),
		UpdatedAt: time.Date(2026, 9, 20, 15, 4, 31, 0, time.UTC),
	}
}

// guideDryRun is the guide §11.1 dry-run example (fixture dry_run.json).
func guideDryRun() apitypes.DryRunResult {
	return apitypes.DryRunResult{
		Valid: false,
		Violations: []apitypes.Violation{
			{Rule: "privileged", Service: "web", Path: "services.web.privileged", Message: "privileged containers are not allowed"},
		},
		Normalized: json.RawMessage(`{"services":{"web":{"image":"ghcr.io/acme/web:1.4","privileged":true}}}`),
		Budget:     apitypes.DryRunBudget{MemoryBytes: 2147483648, CPUMillicores: 1500, DiskBytes: 10737418240},
		Ports:      2,
		Warnings:   []string{"services.web.deploy.replicas ignored"},
		Capacity:   apitypes.DryRunCapacity{Fits: true},
	}
}

// guideHostnameRows is the guide §11.3 hostname table example.
func guideHostnameRows() []apitypes.HostnameRow {
	return []apitypes.HostnameRow{
		{Hostname: "blog.customer.com", DeploymentID: "app-7f3a9c", Service: "web",
			ContainerPort: 8080, Protocol: "tcp", HostIP: "10.77.0.7", HostPort: 20417},
	}
}

func intPtr(i int) *int { return &i }

func int64Ptr(i int64) *int64 { return &i }

// restoreBody is a valid restore_from create body.
func restoreBody() string {
	return `{"deployment_id":"app-1","restore_from":{"target":"b2-main","backup_id":"bk-1"}}`
}

func TestCreate_202WithOperationAndLocation(t *testing.T) {
	env := newTestEnv(t)
	status, hdr, body := env.doFull(env.signer(), "POST", "/v1/deployments", []byte(createBody("")))
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, body)
	}
	if loc := hdr.Get("Location"); loc != "/v1/operations/"+opID("c") {
		t.Fatalf("Location: got %q, want /v1/operations/%s", loc, opID("c"))
	}
	var op apitypes.Operation
	if err := json.Unmarshal([]byte(body), &op); err != nil {
		t.Fatalf("decode operation: %v", err)
	}
	if op.Kind != apitypes.OpDeploymentCreate {
		t.Fatalf("kind: got %q, want %q", op.Kind, apitypes.OpDeploymentCreate)
	}
	if op.DeploymentID != "app-1" {
		t.Fatalf("deployment_id: got %q, want app-1", op.DeploymentID)
	}
	if op.State != apitypes.OpRunning {
		t.Fatalf("state: got %q, want %q", op.State, apitypes.OpRunning)
	}
}

func TestCreate_WaitTrueReturns201WithDeployment(t *testing.T) {
	env := newTestEnv(t)
	env.ops.waitFn = func(ctx context.Context, id string, max time.Duration) (apitypes.Operation, bool, error) {
		return apitypes.Operation{ID: id, State: apitypes.OpSucceeded, DeploymentID: "app-1"}, true, nil
	}
	status, body := env.do(env.signer(), "POST", "/v1/deployments?wait=true", []byte(createBody("")))
	if status != http.StatusCreated {
		t.Fatalf("status: got %d, want 201 (body %s)", status, body)
	}
	var dep apitypes.Deployment
	if err := json.Unmarshal([]byte(body), &dep); err != nil {
		t.Fatalf("decode deployment: %v", err)
	}
	if dep.DeploymentID != "app-1" {
		t.Fatalf("deployment_id: got %q, want app-1", dep.DeploymentID)
	}
}

func TestCreate_WaitTimeoutReturns202(t *testing.T) {
	env := newTestEnv(t)
	env.ops.waitFn = func(ctx context.Context, id string, max time.Duration) (apitypes.Operation, bool, error) {
		if max != apitypes.WaitMax {
			t.Errorf("wait max: got %v, want %v", max, apitypes.WaitMax)
		}
		env.clk.(*sys.FakeClock).Advance(apitypes.WaitMax)
		return apitypes.Operation{ID: id, State: apitypes.OpRunning}, false, nil
	}
	status, body := env.do(env.signer(), "POST", "/v1/deployments?wait=true", []byte(createBody("")))
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, body)
	}
	var op apitypes.Operation
	if err := json.Unmarshal([]byte(body), &op); err != nil {
		t.Fatalf("decode operation: %v", err)
	}
	if op.State != apitypes.OpRunning {
		t.Fatalf("state: got %q, want %q", op.State, apitypes.OpRunning)
	}
}

func TestCreate_WaitFailedOperationReturnsItsErrorStatus(t *testing.T) {
	env := newTestEnv(t)
	env.ops.waitFn = func(ctx context.Context, id string, max time.Duration) (apitypes.Operation, bool, error) {
		return apitypes.Operation{ID: id, State: apitypes.OpFailed,
			Error: &apitypes.ErrorDetail{Code: apierr.ImagePullFailed, Message: "pull failed"}}, true, nil
	}
	status, body := env.do(env.signer(), "POST", "/v1/deployments?wait=true", []byte(createBody("")))
	assertError(t, status, body, wantErr{status: http.StatusUnprocessableEntity, code: apierr.ImagePullFailed})
}

func TestCreate_ReadOnlyKeyForbidden(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.do(env.roSigner(), "POST", "/v1/deployments", []byte(createBody("")))
	assertError(t, status, body, wantErr{status: http.StatusForbidden, code: apierr.Forbidden})
}

func TestCreate_PolicyViolation422ListsAll(t *testing.T) {
	env := newTestEnv(t)
	env.eng.createFn = func(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.Operation, error) {
		return apitypes.Operation{}, apierr.NewCode(apierr.PolicyViolation, "policy violation").
			WithDetails("violations", []map[string]any{
				{"rule": "privileged", "service": "web", "path": "services.web.privileged", "message": "privileged containers are not allowed"},
				{"rule": "host_network", "service": "web", "path": "services.web.network_mode", "message": "host network is not allowed"},
			})
	}
	status, body := env.do(env.signer(), "POST", "/v1/deployments", []byte(createBody("")))
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("status: got %d, want 422 (body %s)", status, body)
	}
	var eb apitypes.ErrorBody
	if err := json.Unmarshal([]byte(body), &eb); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if eb.Error.Code != apierr.PolicyViolation {
		t.Fatalf("code: got %q, want %q", eb.Error.Code, apierr.PolicyViolation)
	}
	viols, ok := eb.Error.Details["violations"].([]any)
	if !ok || len(viols) != 2 {
		t.Fatalf("details.violations: got %v, want 2 entries", eb.Error.Details["violations"])
	}
}

func TestCreate_Duplicate409DeploymentExists(t *testing.T) {
	env := newTestEnv(t)
	env.eng.createFn = func(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.Operation, error) {
		return apitypes.Operation{}, apierr.NewCode(apierr.DeploymentExists, "deployment exists")
	}
	status, body := env.do(env.signer(), "POST", "/v1/deployments", []byte(createBody("")))
	assertError(t, status, body, wantErr{status: http.StatusConflict, code: apierr.DeploymentExists})
}

func TestCreate_IdenticalSpecReturnsExistingOperation(t *testing.T) {
	env := newTestEnv(t)
	env.eng.createFn = func(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.Operation, error) {
		return apitypes.Operation{ID: opID("stored"), Kind: apitypes.OpDeploymentCreate,
			DeploymentID: "app-1", State: apitypes.OpSucceeded}, nil
	}
	status, body := env.do(env.signer(), "POST", "/v1/deployments", []byte(createBody("")))
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, body)
	}
	var op apitypes.Operation
	if err := json.Unmarshal([]byte(body), &op); err != nil {
		t.Fatalf("decode operation: %v", err)
	}
	if op.ID != opID("stored") {
		t.Fatalf("operation id: got %q, want %q", op.ID, opID("stored"))
	}
}

func TestCreate_CapacityError409Details(t *testing.T) {
	env := newTestEnv(t)
	env.eng.createFn = func(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.Operation, error) {
		return apitypes.Operation{}, apierr.NewCode(apierr.InsufficientCapacity, "no capacity").
			WithDetails("resource", "memory").
			WithDetails("required", int64(1073741824)).
			WithDetails("available", int64(536870912)).
			WithDetails("running_deployments", 3)
	}
	status, body := env.do(env.signer(), "POST", "/v1/deployments", []byte(createBody("")))
	if status != http.StatusConflict {
		t.Fatalf("status: got %d, want 409 (body %s)", status, body)
	}
	var eb apitypes.ErrorBody
	if err := json.Unmarshal([]byte(body), &eb); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	for _, k := range []string{"resource", "required", "available", "running_deployments"} {
		if _, ok := eb.Error.Details[k]; !ok {
			t.Errorf("missing details.%s: %v", k, eb.Error.Details)
		}
	}
}

func TestCreate_HostDiskLow409(t *testing.T) {
	env := newTestEnv(t)
	env.eng.createFn = func(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.Operation, error) {
		return apitypes.Operation{}, apierr.NewCode(apierr.HostDiskLow, "host disk low")
	}
	status, body := env.do(env.signer(), "POST", "/v1/deployments", []byte(createBody("")))
	assertError(t, status, body, wantErr{status: http.StatusConflict, code: apierr.HostDiskLow})
}

func TestCreate_InvalidCompose400(t *testing.T) {
	env := newTestEnv(t)
	env.eng.createFn = func(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.Operation, error) {
		return apitypes.Operation{}, apierr.NewCode(apierr.InvalidCompose, "invalid compose").
			WithDetails("line", 3)
	}
	status, body := env.do(env.signer(), "POST", "/v1/deployments", []byte(createBody("")))
	if status != http.StatusBadRequest {
		t.Fatalf("status: got %d, want 400 (body %s)", status, body)
	}
	var eb apitypes.ErrorBody
	if err := json.Unmarshal([]byte(body), &eb); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if eb.Error.Code != apierr.InvalidCompose {
		t.Fatalf("code: got %q, want %q", eb.Error.Code, apierr.InvalidCompose)
	}
	if eb.Error.Details["line"] != float64(3) {
		t.Fatalf("details.line: got %v, want 3", eb.Error.Details["line"])
	}
}

func TestCreate_NotReady503(t *testing.T) {
	env := newTestEnv(t)
	env.eng.createFn = func(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.Operation, error) {
		return apitypes.Operation{}, apierr.NewCode(apierr.NotReady, "not ready")
	}
	status, body := env.do(env.signer(), "POST", "/v1/deployments", []byte(createBody("")))
	assertError(t, status, body, wantErr{status: http.StatusServiceUnavailable, code: apierr.NotReady})
}

func TestCreate_SealedFieldsPassedThroughUntouched(t *testing.T) {
	env := newTestEnv(t)
	sealed := `{"v":1,"enc":"6cIc0NFgK6lVXX-48Z9B2IkWI3nE2FtXny07PpwNywU","ct":"0I4bA2qdkBGdjZ4Sao47R2oh4PZhsyphGikNOsR7NuXQjhsDap2QEZ2NnhJqjjtHaiHg9mGzKmEaKQ06xHs25Q"}`
	body := `{"deployment_id":"app-1","compose":` + strconv.Quote(validCompose) +
		`,"env_secret":{"sealed":` + sealed + `}` +
		`,"registry_auth":[{"server":"ghcr.io","sealed":` + sealed + `}]}`
	status, resp := env.do(env.signer(), "POST", "/v1/deployments", []byte(body))
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, resp)
	}
	want := apitypes.SealedValue{V: 1, Enc: "6cIc0NFgK6lVXX-48Z9B2IkWI3nE2FtXny07PpwNywU", CT: "0I4bA2qdkBGdjZ4Sao47R2oh4PZhsyphGikNOsR7NuXQjhsDap2QEZ2NnhJqjjtHaiHg9mGzKmEaKQ06xHs25Q"}
	if env.eng.lastReq.EnvSecret == nil || env.eng.lastReq.EnvSecret.Sealed != want {
		t.Fatalf("env_secret: got %+v, want %+v", env.eng.lastReq.EnvSecret, want)
	}
	if len(env.eng.lastReq.RegistryAuth) != 1 || env.eng.lastReq.RegistryAuth[0].Sealed != want {
		t.Fatalf("registry_auth: got %+v, want sealed %+v", env.eng.lastReq.RegistryAuth, want)
	}
}

func TestIdempotencyKeyOnCreateReplays(t *testing.T) {
	env := newTestEnv(t)
	body := []byte(createBody(""))
	send := func() (int, http.Header, string) {
		req := env.signer().req("POST", "/v1/deployments", body)
		req.Header.Set("Idempotency-Key", "key-1")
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
	if env.eng.creates != 1 {
		t.Fatalf("engine Create calls: got %d, want 1", env.eng.creates)
	}
}

func TestCreate_DryRunReturns200DryRunResult(t *testing.T) {
	env := newTestEnv(t)
	env.eng.dryRunFn = func(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.DryRunResult, error) {
		return guideDryRun(), nil
	}
	status, body := env.do(env.signer(), "POST", "/v1/deployments?dry_run=true", []byte(createBody("")))
	if status != http.StatusOK {
		t.Fatalf("status: got %d, want 200 (body %s)", status, body)
	}
	var res apitypes.DryRunResult
	assertGolden(t, "dry_run", []byte(body), &res)
}

func TestCreate_DryRunHasNoSideEffects(t *testing.T) {
	env := newTestEnv(t)
	status, hdr, body := env.doFull(env.signer(), "POST", "/v1/deployments?dry_run=true", []byte(createBody("")))
	if status != http.StatusOK {
		t.Fatalf("status: got %d, want 200 (body %s)", status, body)
	}
	if env.eng.creates != 0 {
		t.Fatalf("engine Create calls: got %d, want 0", env.eng.creates)
	}
	if loc := hdr.Get("Location"); loc != "" {
		t.Fatalf("Location: got %q, want none", loc)
	}
}

func TestCreate_DryRunWithViolationsIs200ValidFalse(t *testing.T) {
	env := newTestEnv(t)
	env.eng.dryRunFn = func(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.DryRunResult, error) {
		return apitypes.DryRunResult{
			Valid: false,
			Violations: []apitypes.Violation{
				{Rule: "privileged", Service: "web", Path: "services.web.privileged", Message: "privileged containers are not allowed"},
			},
			Capacity: apitypes.DryRunCapacity{Fits: false},
		}, nil
	}
	status, body := env.do(env.signer(), "POST", "/v1/deployments?dry_run=true", []byte(createBody("")))
	if status != http.StatusOK {
		t.Fatalf("status: got %d, want 200 (body %s)", status, body)
	}
	var res apitypes.DryRunResult
	if err := json.Unmarshal([]byte(body), &res); err != nil {
		t.Fatalf("decode dry run: %v", err)
	}
	if res.Valid {
		t.Fatal("valid: got true, want false")
	}
	if len(res.Violations) != 1 {
		t.Fatalf("violations: got %d, want 1", len(res.Violations))
	}
}

func TestCreate_DryRunWithRestoreFromIs400(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.do(env.signer(), "POST", "/v1/deployments?dry_run=true", []byte(restoreBody()))
	assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidRequest})
}

func TestComposeValidate_SameResultAsDryRun(t *testing.T) {
	env := newTestEnv(t)
	compose := "services:\n  web:\n    image: docker.io/library/nginx:alpine\n"
	envBody := `{"compose":` + strconv.Quote(compose) + `,"env":{"APP_ENV":"production"}}`
	status1, body1 := env.do(env.signer(), "POST", "/v1/compose/validate", []byte(envBody))
	if status1 != http.StatusOK {
		t.Fatalf("compose/validate: got %d, want 200 (body %s)", status1, body1)
	}
	status2, body2 := env.do(env.signer(), "POST", "/v1/deployments?dry_run=true",
		[]byte(`{"deployment_id":"app-1","compose":`+strconv.Quote(compose)+`,"env":{"APP_ENV":"production"}}`))
	if status2 != http.StatusOK {
		t.Fatalf("dry run: got %d, want 200 (body %s)", status2, body2)
	}
	if body1 != body2 {
		t.Fatalf("bodies differ:\ncompose/validate: %s\ndry run:          %s", body1, body2)
	}
	if env.eng.lastDryReq.Compose != compose {
		t.Fatalf("compose passed to DryRun: got %q", env.eng.lastDryReq.Compose)
	}
	if env.eng.lastDryReq.Env["APP_ENV"] != "production" {
		t.Fatalf("env passed to DryRun: got %v", env.eng.lastDryReq.Env)
	}
}

func TestComposeValidate_RejectsExtraFields(t *testing.T) {
	env := newTestEnv(t)
	body := `{"compose":` + strconv.Quote(validCompose) + `,"deployment_id":"app-1"}`
	status, resp := env.do(env.signer(), "POST", "/v1/compose/validate", []byte(body))
	assertError(t, status, resp, wantErr{status: http.StatusBadRequest, code: apierr.InvalidBody, field: "deployment_id"})
}

func TestComposeValidate_RequiresAdmin(t *testing.T) {
	env := newTestEnv(t)
	body := `{"compose":` + strconv.Quote(validCompose) + `}`
	status, resp := env.do(env.roSigner(), "POST", "/v1/compose/validate", []byte(body))
	assertError(t, status, resp, wantErr{status: http.StatusForbidden, code: apierr.Forbidden})
}

func TestCreate_RestoreFromRoutesToRestoreHandler(t *testing.T) {
	env := newTestEnv(t)
	status, hdr, body := env.doFull(env.signer(), "POST", "/v1/deployments", []byte(restoreBody()))
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, body)
	}
	if loc := hdr.Get("Location"); loc != "/v1/operations/"+opID("rs") {
		t.Fatalf("Location: got %q, want /v1/operations/%s", loc, opID("rs"))
	}
	if env.res.calls != 1 {
		t.Fatalf("restore calls: got %d, want 1", env.res.calls)
	}
	if env.eng.creates != 0 {
		t.Fatalf("engine Create calls: got %d, want 0", env.eng.creates)
	}
	var op apitypes.Operation
	if err := json.Unmarshal([]byte(body), &op); err != nil {
		t.Fatalf("decode operation: %v", err)
	}
	if op.Kind != apitypes.OpDeploymentRestore {
		t.Fatalf("kind: got %q, want %q", op.Kind, apitypes.OpDeploymentRestore)
	}
}

func TestCreate_RestoreFromWithCompose400(t *testing.T) {
	env := newTestEnv(t)
	body := `{"deployment_id":"app-1","compose":` + strconv.Quote(validCompose) +
		`,"restore_from":{"target":"b2-main","backup_id":"bk-1"}}`
	status, resp := env.do(env.signer(), "POST", "/v1/deployments", []byte(body))
	assertError(t, status, resp, wantErr{status: http.StatusBadRequest, code: apierr.InvalidRequest, param: "restore_from"})
}

func TestCreate_RestoreFromNilHandlerIs503NotReady(t *testing.T) {
	env := newTestEnvDeps(t, func(d *Deps) { d.Restore = nil })
	status, body := env.do(env.signer(), "POST", "/v1/deployments", []byte(restoreBody()))
	assertError(t, status, body, wantErr{status: http.StatusServiceUnavailable, code: apierr.NotReady})
}

func TestGet_404NotFound(t *testing.T) {
	env := newTestEnv(t)
	env.st.getFn = func(ctx context.Context, id string, refresh bool) (apitypes.Deployment, error) {
		return apitypes.Deployment{}, apierr.NewCode(apierr.NotFound, "no such deployment")
	}
	status, body := env.do(env.signer(), "GET", "/v1/deployments/app-1", nil)
	assertError(t, status, body, wantErr{status: http.StatusNotFound, code: apierr.NotFound})
}

func TestGet_ReturnsServicesAndPorts(t *testing.T) {
	env := newTestEnv(t)
	env.st.getFn = func(ctx context.Context, id string, refresh bool) (apitypes.Deployment, error) {
		return guideDeployment(), nil
	}
	status, body := env.do(env.signer(), "GET", "/v1/deployments/app-7f3a9c", nil)
	if status != http.StatusOK {
		t.Fatalf("status: got %d, want 200 (body %s)", status, body)
	}
	var dep apitypes.Deployment
	assertGolden(t, "deployment", []byte(body), &dep)
}

func TestGet_NeverReturnsSecretsOrEnvValues(t *testing.T) {
	env := newTestEnv(t)
	spec := apitypes.DeploymentRequest{
		DeploymentID: "app-1",
		Compose:      validCompose,
		Env:          map[string]string{"DB_PASSWORD": "hunter2", "API_KEY": "sk-1234"},
		EnvSecret: &apitypes.EnvSecret{
			Sealed: apitypes.SealedValue{V: 1, Enc: "enc-secret-1", CT: "ct-secret-1"},
		},
		RegistryAuth: []apitypes.RegistryAuth{
			{Server: "ghcr.io", Sealed: apitypes.SealedValue{V: 1, Enc: "enc-reg-1", CT: "ct-reg-1"}},
		},
	}
	env.st.getFn = func(ctx context.Context, id string, refresh bool) (apitypes.Deployment, error) {
		return toDeployment(state.Deployment{ID: id, State: apitypes.StateRunning, Revision: 1},
			nil, nil, spec, "10.77.0.7"), nil
	}
	status, body := env.do(env.signer(), "GET", "/v1/deployments/app-1", nil)
	if status != http.StatusOK {
		t.Fatalf("status: got %d, want 200 (body %s)", status, body)
	}
	for _, secret := range []string{"hunter2", "sk-1234", "enc-secret-1", "ct-secret-1", "enc-reg-1", "ct-reg-1"} {
		if strings.Contains(body, secret) {
			t.Errorf("response leaks %q", secret)
		}
	}
	var dep apitypes.Deployment
	if err := json.Unmarshal([]byte(body), &dep); err != nil {
		t.Fatalf("decode deployment: %v", err)
	}
	if dep.Env["DB_PASSWORD"] != "***" || dep.Env["API_KEY"] != "***" {
		t.Fatalf("env not redacted: %v", dep.Env)
	}
}

func TestGet_RefreshesFromPodman(t *testing.T) {
	env := newTestEnv(t)
	env.do(env.signer(), "GET", "/v1/deployments/app-1", nil)
	if !env.st.lastRF {
		t.Fatal("refresh flag not passed to State.Get")
	}
}

func TestList_ReturnsItemsNextEnvelope(t *testing.T) {
	env := newTestEnv(t)
	env.st.listFn = func(ctx context.Context, f ListFilter) ([]apitypes.DeploymentSummary, string, error) {
		return []apitypes.DeploymentSummary{{DeploymentID: "app-1", State: apitypes.StateRunning, Revision: 1}}, "", nil
	}
	status, body := env.do(env.signer(), "GET", "/v1/deployments", nil)
	if status != http.StatusOK {
		t.Fatalf("status: got %d, want 200 (body %s)", status, body)
	}
	var l apitypes.List[apitypes.DeploymentSummary]
	if err := json.Unmarshal([]byte(body), &l); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(l.Items) != 1 || l.Items[0].DeploymentID != "app-1" {
		t.Fatalf("items: got %+v", l.Items)
	}
	if l.Next != nil {
		t.Fatalf("next: got %q, want null", *l.Next)
	}
	env.st.listFn = func(ctx context.Context, f ListFilter) ([]apitypes.DeploymentSummary, string, error) {
		return nil, "", nil
	}
	status, body = env.do(env.signer(), "GET", "/v1/deployments", nil)
	if !strings.Contains(body, `"items":[]`) {
		t.Fatalf("empty list must marshal items as []: %s", body)
	}
}

func TestList_LabelFilters(t *testing.T) {
	env := newTestEnv(t)
	env.do(env.signer(), "GET", "/v1/deployments?label=tenant=acme&label=env=prod", nil)
	if env.st.lastF.Labels["tenant"] != "acme" || env.st.lastF.Labels["env"] != "prod" {
		t.Fatalf("labels: got %v", env.st.lastF.Labels)
	}
	status, body := env.do(env.signer(), "GET", "/v1/deployments?label=tenant", nil)
	assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidRequest, param: "label"})
	status, body = env.do(env.signer(), "GET", "/v1/deployments?label==x", nil)
	assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidRequest, param: "label"})
}

func TestList_StateFilter(t *testing.T) {
	env := newTestEnv(t)
	env.do(env.signer(), "GET", "/v1/deployments?state=running", nil)
	if env.st.lastF.State != apitypes.StateRunning {
		t.Fatalf("state: got %q, want running", env.st.lastF.State)
	}
	status, body := env.do(env.signer(), "GET", "/v1/deployments?state=bogus", nil)
	assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidRequest, param: "state"})
}

func TestList_HostnameFilter(t *testing.T) {
	env := newTestEnv(t)
	env.do(env.signer(), "GET", "/v1/deployments?hostname=blog.customer.com", nil)
	if env.st.lastF.Hostname != "blog.customer.com" {
		t.Fatalf("hostname: got %q", env.st.lastF.Hostname)
	}
}

func TestList_PaginationLimitCursor(t *testing.T) {
	env := newTestEnv(t)
	env.do(env.signer(), "GET", "/v1/deployments", nil)
	if env.st.lastF.Limit != apitypes.ListDefaultLimit {
		t.Fatalf("default limit: got %d, want %d", env.st.lastF.Limit, apitypes.ListDefaultLimit)
	}
	env.do(env.signer(), "GET", "/v1/deployments?limit=200", nil)
	if env.st.lastF.Limit != apitypes.ListMaxLimit {
		t.Fatalf("max limit: got %d, want %d", env.st.lastF.Limit, apitypes.ListMaxLimit)
	}
	for _, q := range []string{"limit=201", "limit=0", "limit=abc"} {
		status, body := env.do(env.signer(), "GET", "/v1/deployments?"+q, nil)
		assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidRequest, param: "limit"})
	}
	env.st.listFn = func(ctx context.Context, f ListFilter) ([]apitypes.DeploymentSummary, string, error) {
		if f.Cursor == "" {
			return []apitypes.DeploymentSummary{{DeploymentID: "app-1"}, {DeploymentID: "app-2"}}, encodeCursor("app-2"), nil
		}
		if f.Cursor != "app-2" {
			t.Errorf("cursor: got %q, want app-2 (decoded)", f.Cursor)
		}
		return []apitypes.DeploymentSummary{{DeploymentID: "app-3"}}, "", nil
	}
	status, body := env.do(env.signer(), "GET", "/v1/deployments?limit=2", nil)
	if status != http.StatusOK {
		t.Fatalf("page 1: got %d (body %s)", status, body)
	}
	var l apitypes.List[apitypes.DeploymentSummary]
	if err := json.Unmarshal([]byte(body), &l); err != nil {
		t.Fatalf("decode page 1: %v", err)
	}
	if l.Next == nil || *l.Next != encodeCursor("app-2") {
		t.Fatalf("next: got %v, want %q", l.Next, encodeCursor("app-2"))
	}
	status, body = env.do(env.signer(), "GET", "/v1/deployments?limit=2&cursor="+*l.Next, nil)
	if status != http.StatusOK {
		t.Fatalf("page 2: got %d (body %s)", status, body)
	}
	if err := json.Unmarshal([]byte(body), &l); err != nil {
		t.Fatalf("decode page 2: %v", err)
	}
	if len(l.Items) != 1 || l.Items[0].DeploymentID != "app-3" {
		t.Fatalf("page 2 items: got %+v", l.Items)
	}
	if l.Next != nil {
		t.Fatalf("page 2 next: got %q, want null", *l.Next)
	}
	status, body = env.do(env.signer(), "GET", "/v1/deployments?cursor=AAAA", nil)
	assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidRequest, param: "cursor"})
}

func TestList_ItemsAreSummaries(t *testing.T) {
	env := newTestEnv(t)
	env.st.listFn = func(ctx context.Context, f ListFilter) ([]apitypes.DeploymentSummary, string, error) {
		return []apitypes.DeploymentSummary{{
			DeploymentID: "app-1",
			State:        apitypes.StateRunning,
			Revision:     1,
			Services:     map[string]string{"web": apitypes.StateRunning},
			Ports: []apitypes.PortMapping{
				{Service: "web", ContainerPort: 80, Protocol: "tcp", Kind: "http",
					HostIP: "10.77.0.7", HostPort: 20417,
					Hostnames: []string{"blog.customer.com"}, Groups: []string{"default"}},
			},
			Hostnames: []string{"blog.customer.com"},
			Labels:    map[string]string{"tenant": "acme"},
			UpdatedAt: time.Date(2026, 9, 20, 15, 4, 31, 0, time.UTC),
		}}, "", nil
	}
	status, body := env.do(env.signer(), "GET", "/v1/deployments", nil)
	if status != http.StatusOK {
		t.Fatalf("status: got %d (body %s)", status, body)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("decode: %v", err)
	}
	items, ok := m["items"].([]any)
	if !ok || len(items) != 1 {
		t.Fatalf("items: got %v", m["items"])
	}
	item, ok := items[0].(map[string]any)
	if !ok {
		t.Fatalf("item: got %T", items[0])
	}
	wantKeys := []string{"deployment_id", "state", "revision", "services", "ports", "hostnames", "labels", "updated_at"}
	if len(item) != len(wantKeys) {
		t.Fatalf("item keys: got %d, want %d (%v)", len(item), len(wantKeys), item)
	}
	for _, k := range wantKeys {
		if _, ok := item[k]; !ok {
			t.Errorf("missing key %q in %v", k, item)
		}
	}
}

func TestList_NoPodmanCalls(t *testing.T) {
	env := newTestEnv(t)
	env.do(env.signer(), "GET", "/v1/deployments", nil)
	if env.st.lastID != "" {
		t.Fatalf("State.Get called with %q; List must not refresh from Podman", env.st.lastID)
	}
}

func TestPut_202WithOperation(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.do(env.signer(), "PUT", "/v1/deployments/app-1", []byte(createBody("")))
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, body)
	}
	var op apitypes.Operation
	if err := json.Unmarshal([]byte(body), &op); err != nil {
		t.Fatalf("decode operation: %v", err)
	}
	if op.Kind != apitypes.OpDeploymentUpdate {
		t.Fatalf("kind: got %q, want %q", op.Kind, apitypes.OpDeploymentUpdate)
	}
}

func TestPut_WaitTrueReturns200(t *testing.T) {
	env := newTestEnv(t)
	env.ops.waitFn = func(ctx context.Context, id string, max time.Duration) (apitypes.Operation, bool, error) {
		return apitypes.Operation{ID: id, State: apitypes.OpSucceeded, DeploymentID: "app-1"}, true, nil
	}
	status, body := env.do(env.signer(), "PUT", "/v1/deployments/app-1?wait=true", []byte(createBody("")))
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

func TestPut_IDMismatch400(t *testing.T) {
	env := newTestEnv(t)
	body := `{"deployment_id":"other","compose":` + strconv.Quote(validCompose) + `}`
	status, resp := env.do(env.signer(), "PUT", "/v1/deployments/app-1", []byte(body))
	assertError(t, status, resp, wantErr{status: http.StatusBadRequest, code: apierr.IDMismatch, param: "deployment_id"})
}

func TestPut_PruneVolumesQueryPassedToEngine(t *testing.T) {
	env := newTestEnv(t)
	env.do(env.signer(), "PUT", "/v1/deployments/app-1?prune_volumes=true", []byte(createBody("")))
	if !env.eng.lastOpts.PruneVolumes {
		t.Fatal("prune_volumes not passed to engine")
	}
	status, resp := env.do(env.signer(), "PUT", "/v1/deployments/app-1?prune_volumes=maybe", []byte(createBody("")))
	assertError(t, status, resp, wantErr{status: http.StatusBadRequest, code: apierr.InvalidRequest, param: "prune_volumes"})
}

func TestPut_UnknownDeployment404(t *testing.T) {
	env := newTestEnv(t)
	env.eng.updateFn = func(ctx context.Context, id string, req apitypes.DeploymentRequest, o engine.UpdateOptions) (apitypes.Operation, error) {
		return apitypes.Operation{}, apierr.NewCode(apierr.NotFound, "no such deployment")
	}
	status, body := env.do(env.signer(), "PUT", "/v1/deployments/app-1", []byte(createBody("")))
	assertError(t, status, body, wantErr{status: http.StatusNotFound, code: apierr.NotFound})
}

func TestPut_OperationInProgress409(t *testing.T) {
	env := newTestEnv(t)
	env.eng.updateFn = func(ctx context.Context, id string, req apitypes.DeploymentRequest, o engine.UpdateOptions) (apitypes.Operation, error) {
		return apitypes.Operation{}, apierr.NewCode(apierr.OperationInProgress, "operation in progress").
			WithDetails("operation_id", opID("x"))
	}
	status, body := env.do(env.signer(), "PUT", "/v1/deployments/app-1", []byte(createBody("")))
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
	if eb.Error.Details["operation_id"] != opID("x") {
		t.Fatalf("details.operation_id: got %v, want %q", eb.Error.Details["operation_id"], opID("x"))
	}
}

func TestPatch_MergePatchSemantics(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.doCT(env.signer(), "PATCH", "/v1/deployments/app-1",
		[]byte(`{"hostnames":null,"labels":{"a":"b"}}`),
		map[string]string{"Content-Type": "application/merge-patch+json"})
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, body)
	}
	if env.eng.lastPatch.Hostnames == nil || string(*env.eng.lastPatch.Hostnames) != "null" {
		t.Fatalf("hostnames: got %v, want explicit null", env.eng.lastPatch.Hostnames)
	}
	if env.eng.lastPatch.Labels == nil || string(*env.eng.lastPatch.Labels) != `{"a":"b"}` {
		t.Fatalf("labels: got %v, want {\"a\":\"b\"}", env.eng.lastPatch.Labels)
	}
}

func TestPatch_AcceptsMergePatchAndJSONContentTypes(t *testing.T) {
	env := newTestEnv(t)
	for _, ct := range []string{"application/merge-patch+json", "application/json"} {
		status, body := env.doCT(env.signer(), "PATCH", "/v1/deployments/app-1",
			[]byte(`{"labels":{"a":"b"}}`), map[string]string{"Content-Type": ct})
		if status != http.StatusAccepted {
			t.Fatalf("Content-Type %s: got %d, want 202 (body %s)", ct, status, body)
		}
	}
}

func TestPatch_RejectsOtherContentType(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.doCT(env.signer(), "PATCH", "/v1/deployments/app-1",
		[]byte(`{}`), map[string]string{"Content-Type": "text/plain"})
	assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidRequest, param: "Content-Type"})
}

func TestPatch_NonPatchableFieldIs400InvalidRequest(t *testing.T) {
	env := newTestEnv(t)
	for _, key := range []string{"compose", "network", "post_deploy", "start", "env_secret"} {
		status, body := env.doCT(env.signer(), "PATCH", "/v1/deployments/app-1",
			[]byte(`{`+strconv.Quote(key)+`:null}`),
			map[string]string{"Content-Type": "application/merge-patch+json"})
		assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidRequest, param: key})
	}
}

func TestPatch_UnknownFieldIs400InvalidBody(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.doCT(env.signer(), "PATCH", "/v1/deployments/app-1",
		[]byte(`{"foo":1}`), map[string]string{"Content-Type": "application/merge-patch+json"})
	assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidBody, field: "foo"})
}

func TestPatch_EnvMergeQueuesRecreate(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.doCT(env.signer(), "PATCH", "/v1/deployments/app-1",
		[]byte(`{"env":{"A":"b"}}`), map[string]string{"Content-Type": "application/merge-patch+json"})
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, body)
	}
	if env.eng.lastPatch.Env == nil {
		t.Fatal("env patch not passed to engine")
	}
}

func TestHostnamesPut_202(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.do(env.signer(), "PUT", "/v1/deployments/app-1/hostnames",
		[]byte(`{"hostnames":["a.example.com"]}`))
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, body)
	}
	if len(env.eng.lastHost.Hostnames) != 1 || env.eng.lastHost.Hostnames[0] != "a.example.com" {
		t.Fatalf("hostnames: got %v", env.eng.lastHost.Hostnames)
	}
	var op apitypes.Operation
	if err := json.Unmarshal([]byte(body), &op); err != nil {
		t.Fatalf("decode operation: %v", err)
	}
	if op.Kind != apitypes.OpDeploymentPatch {
		t.Fatalf("kind: got %q, want %q", op.Kind, apitypes.OpDeploymentPatch)
	}
}

func TestHostnamesPut_InvalidHostname400(t *testing.T) {
	env := newTestEnv(t)
	env.eng.hostnamesFn = func(ctx context.Context, id string, h apitypes.HostnamesRequest) (apitypes.Operation, error) {
		return apitypes.Operation{}, apierr.NewCode(apierr.InvalidRequest, "invalid hostname").
			WithDetails("parameter", "hostnames[0]")
	}
	status, body := env.do(env.signer(), "PUT", "/v1/deployments/app-1/hostnames",
		[]byte(`{"hostnames":["BAD"]}`))
	assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidRequest, param: "hostnames[0]"})
}

func TestRedeploy_202(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.do(env.signer(), "POST", "/v1/deployments/app-1/redeploy?service=web",
		[]byte(`{"pull":false}`))
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, body)
	}
	if env.eng.lastService != "web" {
		t.Fatalf("service: got %q, want web", env.eng.lastService)
	}
	if env.eng.lastPull {
		t.Fatal("pull: got true, want false")
	}
	var op apitypes.Operation
	if err := json.Unmarshal([]byte(body), &op); err != nil {
		t.Fatalf("decode operation: %v", err)
	}
	if op.Kind != apitypes.OpDeploymentRedeploy {
		t.Fatalf("kind: got %q, want %q", op.Kind, apitypes.OpDeploymentRedeploy)
	}
}

func TestRedeploy_EmptyBodyDefaultsToPullTrue(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.do(env.signer(), "POST", "/v1/deployments/app-1/redeploy", nil)
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, body)
	}
	if !env.eng.lastPull {
		t.Fatal("pull: got false, want true (empty body defaults)")
	}
}

func TestRedeploy_UnknownFieldIs400(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.do(env.signer(), "POST", "/v1/deployments/app-1/redeploy", []byte(`{"foo":1}`))
	assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidBody, field: "foo"})
}

func TestRoutes_RoleTable(t *testing.T) {
	routes := []struct {
		method, path string
		mutating     bool
	}{
		{"POST", "/v1/deployments", true},
		{"POST", "/v1/compose/validate", true},
		{"GET", "/v1/deployments", false},
		{"GET", "/v1/deployments/app-1", false},
		{"PUT", "/v1/deployments/app-1", true},
		{"PATCH", "/v1/deployments/app-1", true},
		{"PUT", "/v1/deployments/app-1/hostnames", true},
		{"POST", "/v1/deployments/app-1/redeploy", true},
		{"GET", "/v1/hostnames", false},
		{"GET", "/v1/hostnames/blog.example.com", false},
	}
	for _, rt := range routes {
		t.Run(rt.method+" "+rt.path, func(t *testing.T) {
			env := newTestEnv(t)
			body := []byte(createBody(""))
			req := httptest.NewRequest(rt.method, rt.path, bytes.NewReader(body))
			rr := httptest.NewRecorder()
			env.api.Handler().ServeHTTP(rr, req)
			if rr.Code != http.StatusUnauthorized {
				t.Errorf("unsigned: got %d, want 401", rr.Code)
			}
			status, _ := env.do(env.roSigner(), rt.method, rt.path, body)
			if rt.mutating {
				if status != http.StatusForbidden {
					t.Errorf("read-only: got %d, want 403", status)
				}
			} else if status == http.StatusForbidden {
				t.Errorf("read-only GET: got 403")
			}
			status, _ = env.do(env.signer(), rt.method, rt.path, body)
			if status == http.StatusUnauthorized || status == http.StatusForbidden {
				t.Errorf("admin: got %d", status)
			}
		})
	}
}

func TestRoutes_RegisteredInRoutes(t *testing.T) {
	env := newTestEnv(t)
	routes := env.api.Routes()
	want := []string{
		"POST /v1/deployments",
		"POST /v1/compose/validate",
		"GET /v1/deployments",
		"GET /v1/deployments/{id}",
		"PUT /v1/deployments/{id}",
		"PATCH /v1/deployments/{id}",
		"PUT /v1/deployments/{id}/hostnames",
		"POST /v1/deployments/{id}/redeploy",
		"GET /v1/hostnames",
		"GET /v1/hostnames/{name}",
	}
	for _, w := range want {
		found := false
		for _, r := range routes {
			if r == w {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("route %q not registered; have %v", w, routes)
		}
	}
}

func TestResponses_MatchApitypesGolden(t *testing.T) {
	env := newTestEnv(t)
	env.st.getFn = func(ctx context.Context, id string, refresh bool) (apitypes.Deployment, error) {
		return guideDeployment(), nil
	}
	status, body := env.do(env.signer(), "GET", "/v1/deployments/app-7f3a9c", nil)
	if status != http.StatusOK {
		t.Fatalf("GET deployment: got %d (body %s)", status, body)
	}
	var dep apitypes.Deployment
	assertGolden(t, "deployment", []byte(body), &dep)

	env.eng.dryRunFn = func(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.DryRunResult, error) {
		return guideDryRun(), nil
	}
	status, body = env.do(env.signer(), "POST", "/v1/deployments?dry_run=true", []byte(createBody("")))
	if status != http.StatusOK {
		t.Fatalf("dry run: got %d (body %s)", status, body)
	}
	var res apitypes.DryRunResult
	assertGolden(t, "dry_run", []byte(body), &res)

	env.hn.allFn = func(ctx context.Context) ([]apitypes.HostnameRow, error) {
		return guideHostnameRows(), nil
	}
	status, body = env.do(env.signer(), "GET", "/v1/hostnames", nil)
	if status != http.StatusOK {
		t.Fatalf("hostnames: got %d (body %s)", status, body)
	}
	var rows apitypes.List[apitypes.HostnameRow]
	assertGolden(t, "hostnames", []byte(body), &rows)
}
