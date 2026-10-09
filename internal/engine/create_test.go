// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// waitForOpAdvancing advances the fake clock until the operation is
// terminal, for tests whose start step waits on the clock ticker.
func waitForOpAdvancing(t *testing.T, env *testEnv, opID string) state.Operation {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		op, err := env.st.GetOperation(context.Background(), opID)
		if err != nil {
			t.Fatalf("GetOperation: %v", err)
		}
		if op.State == apitypes.OpSucceeded || op.State == apitypes.OpFailed {
			return op
		}
		if time.Now().After(deadline) {
			t.Fatalf("operation %s did not finish (state %s)", opID, op.State)
		}
		env.clk.Advance(time.Second)
		time.Sleep(5 * time.Millisecond)
	}
}

// createAndWait runs Create and waits for the operation to finish,
// advancing the fake clock as needed.
func createAndWait(t *testing.T, env *testEnv, req apitypes.DeploymentRequest) state.Operation {
	t.Helper()
	op, err := env.e.Create(context.Background(), req)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	return waitForOpAdvancing(t, env, op.ID)
}

// opError decodes the operation's canonical error.
func opError(t *testing.T, op state.Operation) apitypes.ErrorDetail {
	t.Helper()
	if op.State != apitypes.OpFailed {
		t.Fatalf("op state = %s, want failed", op.State)
	}
	if op.ErrorJSON == nil || string(op.ErrorJSON) == "null" {
		t.Fatalf("op has no error")
	}
	var ed apitypes.ErrorDetail
	if err := json.Unmarshal(op.ErrorJSON, &ed); err != nil {
		t.Fatalf("decode op error: %v", err)
	}
	return ed
}

// resultDeployment decodes the operation result as a Deployment.
func resultDeployment(t *testing.T, op state.Operation) apitypes.Deployment {
	t.Helper()
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op.State)
	}
	var d apitypes.Deployment
	if err := json.Unmarshal(op.ResultJSON, &d); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	return d
}

// assertNoPodmanCalls fails unless the fake recorded no calls.
func assertNoPodmanCalls(t *testing.T, env *testEnv) {
	t.Helper()
	if calls := env.fake.Calls(); len(calls) > 0 {
		t.Fatalf("unexpected podman calls: %v", calls)
	}
}

// assertNoDeploymentRow fails unless no deployment row exists.
func assertNoDeploymentRow(t *testing.T, env *testEnv, depID string) {
	t.Helper()
	if _, err := env.st.GetDeployment(context.Background(), depID); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("deployment row exists (err %v), want none", err)
	}
}

func TestCreate_HappyPath(t *testing.T) {
	env := newTestEngine(t)
	op := createAndWait(t, env, happyReq())

	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	if dep.State != apitypes.StateRunning {
		t.Fatalf("deployment state = %s, want running", dep.State)
	}

	cs, nets, vols, secs := env.fake.Counts()
	if cs != 2 || nets != 1 || vols != 1 || secs != 0 {
		t.Fatalf("resources = %d containers, %d networks, %d volumes, %d secrets; want 2/1/1/0", cs, nets, vols, secs)
	}
	containers, err := env.fake.ListContainers(context.Background(), map[string]string{"scagent.deployment": "app-1"})
	if err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	if len(containers) != 2 {
		t.Fatalf("containers with label = %d, want 2", len(containers))
	}
	for _, c := range containers {
		if c.State != "running" {
			t.Fatalf("container %s state = %s, want running", c.Name, c.State)
		}
	}

	// Calls in expected order: pull both images (db first: services are
	// sorted by name), then network, volume, containers, then start.
	calls := env.fake.Calls()
	wantPrefix := []string{
		"PullImage:docker.io/library/postgres:16",
		"PullImage:ghcr.io/acme/web:1.4",
		"CreateNetwork:scagent-app-1-default",
		"CreateVolume:scagent-app-1-pgdata",
		"CreateContainer:scagent-app-1-db-1",
		"CreateContainer:scagent-app-1-web-1",
	}
	if len(calls) < len(wantPrefix) {
		t.Fatalf("calls = %v, want at least %v", calls, wantPrefix)
	}
	for i, want := range wantPrefix {
		if calls[i] != want {
			t.Fatalf("call[%d] = %q, want %q (calls %v)", i, calls[i], want, calls)
		}
	}
	var starts []string
	for _, c := range calls {
		if strings.HasPrefix(c, "StartContainer:") {
			starts = append(starts, c)
		}
	}
	if len(starts) != 2 {
		t.Fatalf("StartContainer calls = %v, want 2", starts)
	}

	// Result deployment object.
	res := resultDeployment(t, op)
	if res.DeploymentID != "app-1" || res.State != apitypes.StateRunning {
		t.Fatalf("result = %+v, want app-1 running", res)
	}
	if res.Env["APP_ENV"] != "***" {
		t.Fatalf("env value = %q, want ***", res.Env["APP_ENV"])
	}
	if len(res.Services) != 2 {
		t.Fatalf("services = %d, want 2", len(res.Services))
	}
	for name, svc := range res.Services {
		if svc.State != "running" {
			t.Fatalf("service %s state = %s, want running", name, svc.State)
		}
		if svc.ImageDigest == "" {
			t.Fatalf("service %s has no image_digest", name)
		}
	}
	if len(res.Ports) != 2 {
		t.Fatalf("ports = %d, want 2", len(res.Ports))
	}
	for _, p := range res.Ports {
		if p.HostPort == 0 {
			t.Fatalf("port %d has no host_port", p.ContainerPort)
		}
	}

	// Ports are recorded and stable.
	allocs, err := env.alloc.ForDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("ForDeployment: %v", err)
	}
	if len(allocs) != 2 {
		t.Fatalf("port allocations = %d, want 2", len(allocs))
	}
}

func TestCreate_StartFalseLeavesCreatedNotRunning(t *testing.T) {
	env := newTestEngine(t)
	req := happyReq()
	start := false
	req.Start = &start
	_ = createAndWait(t, env, req)

	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	if dep.State != apitypes.StateStopped {
		t.Fatalf("deployment state = %s, want stopped", dep.State)
	}
	containers, err := env.fake.ListContainers(context.Background(), map[string]string{"scagent.deployment": "app-1"})
	if err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	if len(containers) != 2 {
		t.Fatalf("containers = %d, want 2", len(containers))
	}
	for _, c := range containers {
		if c.State != "created" {
			t.Fatalf("container %s state = %s, want created", c.Name, c.State)
		}
	}
	for _, c := range env.fake.Calls() {
		if strings.HasPrefix(c, "StartContainer") {
			t.Fatalf("unexpected StartContainer call %q with start:false", c)
		}
	}
}

func TestCreate_PolicyViolationRejectedBeforeAnySideEffects(t *testing.T) {
	env := newTestEngine(t)
	req := happyReq()
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    privileged: true
`
	op := createAndWait(t, env, req)
	ed := opError(t, op)
	if ed.Code != apierr.PolicyViolation {
		t.Fatalf("error code = %s, want policy_violation", ed.Code)
	}
	assertNoPodmanCalls(t, env)
	assertNoDeploymentRow(t, env, "app-1")
}

func TestCreate_CapacityRefused(t *testing.T) {
	env := newTestEngine(t)
	// A running deployment first, so the refusal reports it.
	createAndWait(t, env, happyReq())
	env.fake.ResetCalls()
	req := happyReq()
	req.DeploymentID = "app-2"
	// The demand is the sum of the per-service limits (the budget only
	// caps it), so two 8 GiB services exceed the available memory.
	mem := int64(8 << 30)
	req.Services = map[string]apitypes.ServiceOverlay{
		"web": {Resources: &apitypes.ServiceResources{MemoryBytes: &mem}},
		"db":  {Resources: &apitypes.ServiceResources{MemoryBytes: &mem}},
	}
	req.Resources = nil
	op := createAndWait(t, env, req)
	ed := opError(t, op)
	if ed.Code != apierr.InsufficientCapacity {
		t.Fatalf("error code = %s, want insufficient_capacity", ed.Code)
	}
	if ed.Details["resource"] != "memory" {
		t.Fatalf("details.resource = %v, want memory", ed.Details["resource"])
	}
	if _, ok := ed.Details["required"]; !ok {
		t.Fatalf("details.required missing: %v", ed.Details)
	}
	if _, ok := ed.Details["available"]; !ok {
		t.Fatalf("details.available missing: %v", ed.Details)
	}
	if _, ok := ed.Details["running_deployments"]; !ok {
		t.Fatalf("details.running_deployments missing: %v", ed.Details)
	}
	assertNoPodmanCalls(t, env)
	assertNoDeploymentRow(t, env, "app-2")
}

func TestCreate_HostDiskLowRefused(t *testing.T) {
	env := newTestEngineOpts(t, engineOpts{diskPct: 5})
	op := createAndWait(t, env, happyReq())
	ed := opError(t, op)
	if ed.Code != apierr.HostDiskLow {
		t.Fatalf("error code = %s, want host_disk_low", ed.Code)
	}
	assertNoPodmanCalls(t, env)
	assertNoDeploymentRow(t, env, "app-1")
}

func TestCreate_UnsetRequiredInterpolationIsInvalidCompose(t *testing.T) {
	env := newTestEngine(t)
	req := happyReq()
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    environment:
      DB_PASSWORD: ${DB_PASSWORD:?}
`
	op := createAndWait(t, env, req)
	ed := opError(t, op)
	if ed.Code != apierr.InvalidCompose {
		t.Fatalf("error code = %s, want invalid_compose", ed.Code)
	}
	if _, ok := ed.Details["line"]; !ok {
		t.Fatalf("details.line missing: %v", ed.Details)
	}
	assertNoPodmanCalls(t, env)
	assertNoDeploymentRow(t, env, "app-1")
}

func TestCreate_InterpolatesOnlyFromEnvAndEnvSecret(t *testing.T) {
	env := newTestEngine(t)
	req := happyReq()
	// HOME is set in the agent's process environment but must never be
	// visible to interpolation.
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    environment:
      HOME: ${HOME:?}
`
	op := createAndWait(t, env, req)
	ed := opError(t, op)
	if ed.Code != apierr.InvalidCompose {
		t.Fatalf("error code = %s, want invalid_compose (agent env leaked)", ed.Code)
	}
}

func TestCreate_RestoreFromRejected(t *testing.T) {
	env := newTestEngine(t)
	req := happyReq()
	req.RestoreFrom = &apitypes.RestoreFrom{Target: "b2", BackupID: "b1", SourceDeploymentID: "old"}
	_, err := env.e.Create(context.Background(), req)
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.InvalidRequest {
		t.Fatalf("Create err = %v, want invalid_request", err)
	}
}

func TestCreate_UsesDeploymentIDNotID(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, happyReq())
	containers, err := env.fake.ListContainers(context.Background(), map[string]string{"scagent.deployment": "app-1"})
	if err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	if len(containers) != 2 {
		t.Fatalf("containers with scagent.deployment=app-1 = %d, want 2", len(containers))
	}
}
func TestCreate_DuplicateIDIs409(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, happyReq())
	req2 := happyReq()
	req2.Compose = `services:
  web:
    image: ghcr.io/acme/web:2.0
`
	_, err := env.e.Create(context.Background(), req2)
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.DeploymentExists {
		t.Fatalf("Create err = %v, want deployment_exists", err)
	}
}

func TestCreate_SameSpecIdempotent(t *testing.T) {
	env := newTestEngine(t)
	op1 := createAndWait(t, env, happyReq())
	op2, err := env.e.Create(context.Background(), happyReq())
	if err != nil {
		t.Fatalf("second Create: %v", err)
	}
	if op2.ID != op1.ID {
		t.Fatalf("second op id = %s, want %s (same spec must be idempotent)", op2.ID, op1.ID)
	}
	if op2.State != apitypes.OpSucceeded {
		t.Fatalf("second op state = %s, want succeeded", op2.State)
	}
}

func TestCreate_ImagePulledOncePerDistinctImage(t *testing.T) {
	env := newTestEngine(t)
	req := happyReq()
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
  db:
    image: ghcr.io/acme/web:1.4
`
	createAndWait(t, env, req)
	pulls := 0
	for _, c := range env.fake.Calls() {
		if c == "PullImage:ghcr.io/acme/web:1.4" {
			pulls++
		}
	}
	if pulls != 1 {
		t.Fatalf("PullImage calls for shared image = %d, want 1", pulls)
	}
}

func TestCreate_RegistryAuthOnlyForMatchingRegistry(t *testing.T) {
	env := newTestEngine(t)
	req := happyReq()
	req.RegistryAuth = []apitypes.RegistryAuth{
		sealedAuth(t, env.sealer, "app-1", "ghcr.io", map[string]string{"username": "u1", "password": "p1"}),
		sealedAuth(t, env.sealer, "app-1", "docker.io", map[string]string{"username": "u2", "password": "p2"}),
	}
	createAndWait(t, env, req)
	calls := env.fake.Calls()
	// The fake records PullImageAuth:<server> immediately before the
	// pull that used it.
	var auths []string
	for _, c := range calls {
		if strings.HasPrefix(c, "PullImageAuth:") {
			auths = append(auths, strings.TrimPrefix(c, "PullImageAuth:"))
		}
	}
	if len(auths) != 2 {
		t.Fatalf("PullImageAuth calls = %v, want 2", auths)
	}
	// Services are pulled in name order: db (docker.io) before web
	// (ghcr.io).
	if auths[0] != "docker.io" || auths[1] != "ghcr.io" {
		t.Fatalf("auth order = %v, want [docker.io ghcr.io]", auths)
	}
}

func TestCreate_RegistryAuthAnonymousWhenNoEntry(t *testing.T) {
	env := newTestEngine(t)
	req := happyReq()
	req.RegistryAuth = []apitypes.RegistryAuth{
		sealedAuth(t, env.sealer, "app-1", "quay.io", map[string]string{"username": "u", "password": "p"}),
	}
	createAndWait(t, env, req)
	for _, c := range env.fake.Calls() {
		if strings.HasPrefix(c, "PullImageAuth:") {
			t.Fatalf("unexpected auth used for non-matching registry: %q", c)
		}
	}
}

func TestCreate_RegistryAuthDockerIONormalization(t *testing.T) {
	env := newTestEngine(t)
	req := happyReq()
	// index.docker.io and docker.io are the same registry (guide §11.1).
	// The value is sealed under the normalized server's AAD; the entry
	// presents the alias.
	entry := sealedAuth(t, env.sealer, "app-1", "docker.io", map[string]string{"username": "u", "password": "p"})
	entry.Server = "index.docker.io"
	req.RegistryAuth = []apitypes.RegistryAuth{entry}
	createAndWait(t, env, req)
	found := false
	for _, c := range env.fake.Calls() {
		if c == "PullImageAuth:docker.io" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no PullImageAuth:docker.io for index.docker.io credential: %v", env.fake.Calls())
	}
}

func TestCreate_RegistryAuthOpenedWithPerServerAAD(t *testing.T) {
	env := newTestEngine(t)
	req := happyReq()
	req.RegistryAuth = []apitypes.RegistryAuth{
		sealedAuth(t, env.sealer, "app-1", "ghcr.io", map[string]string{"username": "u1", "password": "p1"}),
		sealedAuth(t, env.sealer, "app-1", "docker.io", map[string]string{"username": "u2", "password": "p2"}),
	}
	createAndWait(t, env, req)
	aads := env.sealer.AADs()
	if !contains(aads, "app-1|registry_auth|ghcr.io") || !contains(aads, "app-1|registry_auth|docker.io") {
		t.Fatalf("opened AADs = %v, want per-server registry_auth AADs", aads)
	}

	// An entry sealed for another server cannot be opened.
	req2 := happyReq()
	req2.DeploymentID = "app-2"
	req2.RegistryAuth = []apitypes.RegistryAuth{
		{Server: "quay.io", Sealed: apitypes.SealedValue{V: 1, Enc: "test", CT: "x"}},
	}
	env.fake.ResetCalls()
	op := createAndWait(t, env, req2)
	ed := opError(t, op)
	if ed.Code != apierr.InvalidSealedValue {
		t.Fatalf("error code = %s, want invalid_sealed_value", ed.Code)
	}
	assertNoPodmanCalls(t, env)
}

func TestCreate_PullErrorIsRegistryError(t *testing.T) {
	env := newTestEngine(t)
	env.fake.FailOn("PullImage", errors.New("manifest unknown"))
	req := happyReq()
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
`
	op := createAndWait(t, env, req)
	ed := opError(t, op)
	if ed.Code != apierr.ImagePullFailed {
		t.Fatalf("error code = %s, want image_pull_failed", ed.Code)
	}
	if ed.Details["image"] != "ghcr.io/acme/web:1.4" {
		t.Fatalf("details.image = %v, want ghcr.io/acme/web:1.4", ed.Details["image"])
	}
	if strings.Contains(ed.Message, "manifest unknown") {
		t.Fatalf("error message leaks the internal error: %q", ed.Message)
	}
	// Rollback ran: nothing left, ports released, row failed.
	cs, nets, vols, secs := env.fake.Counts()
	if cs != 0 || nets != 0 || vols != 0 || secs != 0 {
		t.Fatalf("resources after rollback = %d/%d/%d/%d, want 0/0/0/0", cs, nets, vols, secs)
	}
	allocs, err := env.alloc.ForDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("ForDeployment: %v", err)
	}
	if len(allocs) != 0 {
		t.Fatalf("port allocations after rollback = %d, want 0", len(allocs))
	}
	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	if dep.State != apitypes.StateFailed {
		t.Fatalf("deployment state = %s, want failed", dep.State)
	}
	if string(dep.LastErrorJSON) == "null" {
		t.Fatalf("last_error not set on failed deployment")
	}
}

func contains(hay []string, needle string) bool {
	for _, s := range hay {
		if s == needle {
			return true
		}
	}
	return false
}
func TestCreate_EnvSecretOpenedWithGuideAAD(t *testing.T) {
	env := newTestEngine(t)
	req := happyReq()
	req.EnvSecret = sealedEnv(t, env.sealer, "app-1", map[string]string{"DB_PASSWORD": "hunter2"})
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    environment:
      DB_PASSWORD: ${DB_PASSWORD}
`
	createAndWait(t, env, req)
	if !contains(env.sealer.AADs(), "app-1|env_secret") {
		t.Fatalf("opened AADs = %v, want app-1|env_secret", env.sealer.AADs())
	}

	// A value sealed for another deployment id cannot be opened.
	req2 := happyReq()
	req2.DeploymentID = "app-2"
	req2.EnvSecret = sealedEnv(t, env.sealer, "other-dep", map[string]string{"DB_PASSWORD": "x"})
	env.fake.ResetCalls()
	op := createAndWait(t, env, req2)
	ed := opError(t, op)
	if ed.Code != apierr.InvalidSealedValue {
		t.Fatalf("error code = %s, want invalid_sealed_value", ed.Code)
	}
	assertNoPodmanCalls(t, env)
}

func TestCreate_InvalidSealedValueIsOpaque(t *testing.T) {
	cases := []struct {
		name string
		req  func(env *testEnv) apitypes.DeploymentRequest
	}{
		{"bad version", func(env *testEnv) apitypes.DeploymentRequest {
			req := happyReq()
			req.EnvSecret = &apitypes.EnvSecret{Sealed: apitypes.SealedValue{V: 99, Enc: "test", CT: "x"}}
			return req
		}},
		{"tampered ciphertext", func(env *testEnv) apitypes.DeploymentRequest {
			req := happyReq()
			req.EnvSecret = &apitypes.EnvSecret{Sealed: apitypes.SealedValue{V: 1, Enc: "test", CT: "tampered"}}
			return req
		}},
		{"wrong key", func(env *testEnv) apitypes.DeploymentRequest {
			req := happyReq()
			req.EnvSecret = sealedEnv(t, env.sealer, "app-1", map[string]string{"A": "b"})
			env.sealer.fail = true
			return req
		}},
		{"wrong aad", func(env *testEnv) apitypes.DeploymentRequest {
			req := happyReq()
			req.EnvSecret = sealedEnv(t, env.sealer, "other-dep", map[string]string{"A": "b"})
			return req
		}},
	}
	var wantCode, wantMsg string
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEngine(t)
			op := createAndWait(t, env, tc.req(env))
			ed := opError(t, op)
			if ed.Code != apierr.InvalidSealedValue {
				t.Fatalf("error code = %s, want invalid_sealed_value", ed.Code)
			}
			if wantCode == "" {
				wantCode, wantMsg = ed.Code, ed.Message
			} else if ed.Code != wantCode || ed.Message != wantMsg {
				t.Fatalf("error (%s, %q) differs from first case (%s, %q): must be opaque",
					ed.Code, ed.Message, wantCode, wantMsg)
			}
			assertNoPodmanCalls(t, env)
		})
	}
}

func TestCreate_EnvSecretNamesValidated(t *testing.T) {
	env := newTestEngine(t)
	req := happyReq()
	req.EnvSecret = sealedEnv(t, env.sealer, "app-1", map[string]string{"1BAD": "x"})
	op := createAndWait(t, env, req)
	ed := opError(t, op)
	if ed.Code != apierr.InvalidRequest {
		t.Fatalf("error code = %s, want invalid_request", ed.Code)
	}
	if ed.Details["parameter"] != "env_secret.1BAD" {
		t.Fatalf("details.parameter = %v, want env_secret.1BAD", ed.Details["parameter"])
	}
	assertNoPodmanCalls(t, env)
}

func TestCreate_SecretsOpenedAndCreatedAsPodmanSecrets(t *testing.T) {
	env := newTestEngine(t)
	req := happyReq()
	req.EnvSecret = sealedEnv(t, env.sealer, "app-1", map[string]string{"db_password": "hunter2"})
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    secrets:
      - db_password
secrets:
  db_password:
    file: /dev/null
`
	createAndWait(t, env, req)

	// The Podman secret holds the plaintext.
	data, ok := env.fake.SecretData("scagent-app-1-db_password")
	if !ok {
		t.Fatalf("podman secret scagent-app-1-db_password not found")
	}
	if string(data) != "hunter2" {
		t.Fatalf("secret data = %q, want hunter2", data)
	}

	// The DB stores only the at-rest encrypted copy: the plaintext must
	// not appear in the stored spec.
	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	if strings.Contains(string(dep.SpecJSON), "hunter2") {
		t.Fatalf("plaintext secret found in stored spec: %s", dep.SpecJSON)
	}
	var stored apitypes.DeploymentRequest
	if err := json.Unmarshal(dep.SpecJSON, &stored); err != nil {
		t.Fatalf("unmarshal stored spec: %v", err)
	}
	if stored.EnvSecret == nil || stored.EnvSecret.Sealed.Enc != "atrest" {
		t.Fatalf("stored env_secret = %+v, want at-rest encrypted copy", stored.EnvSecret)
	}
}

func TestCreate_OperationKindAndIDFormat(t *testing.T) {
	env := newTestEngine(t)
	op, err := env.e.Create(context.Background(), happyReq())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if op.Kind != apitypes.OpDeploymentCreate {
		t.Fatalf("op kind = %s, want deployment.create", op.Kind)
	}
	if !apitypes.IsOperationID(op.ID) {
		t.Fatalf("op id = %q, want ^op_[0-9a-f]{24}$", op.ID)
	}
}

func TestCreate_OperationStepsRecorded(t *testing.T) {
	env := newTestEngine(t)
	op := createAndWait(t, env, happyReq())
	var steps []apitypes.OpStep
	if err := json.Unmarshal(op.ProgressJSON, &steps); err != nil {
		t.Fatalf("decode progress: %v", err)
	}
	type stepState struct {
		Name  string `json:"name"`
		State string `json:"state"`
	}
	out := make([]stepState, 0, len(steps))
	for _, s := range steps {
		out = append(out, stepState{Name: s.Name, State: s.State})
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	testutil.Golden(t, "create-steps", b)
}

func TestCreate_OperationResultIsDeploymentObject(t *testing.T) {
	env := newTestEngine(t)
	req := happyReq()
	req.EnvSecret = sealedEnv(t, env.sealer, "app-1", map[string]string{"db_password": "hunter2"})
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    environment:
      DB_PASSWORD: ${db_password}
`
	op := createAndWait(t, env, req)
	res := resultDeployment(t, op)
	if res.DeploymentID != "app-1" {
		t.Fatalf("result deployment_id = %s, want app-1", res.DeploymentID)
	}
	if res.Env["APP_ENV"] != "***" {
		t.Fatalf("env value = %q, want ***", res.Env["APP_ENV"])
	}
	if strings.Contains(string(op.ResultJSON), "hunter2") {
		t.Fatalf("plaintext secret in operation result: %s", op.ResultJSON)
	}
}

func TestCreate_FailedOperationErrorUsesCanonicalCodeOnly(t *testing.T) {
	env := newTestEngine(t)
	req := happyReq()
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    privileged: true
`
	op := createAndWait(t, env, req)
	ed := opError(t, op)
	if ed.Code != apierr.PolicyViolation {
		t.Fatalf("error code = %s, want policy_violation", ed.Code)
	}
	if ed.Message == "" {
		t.Fatalf("error message empty")
	}
}

func TestCreate_ContextCancelOfRequestDoesNotCancelOperation(t *testing.T) {
	env := newTestEngine(t)
	ctx, cancel := context.WithCancel(context.Background())
	op, err := env.e.Create(ctx, happyReq())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	cancel()
	done := waitForOpAdvancing(t, env, op.ID)
	if done.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded (request cancellation must not kill the operation)", done.State)
	}
}

func TestCreate_ConcurrentDifferentDeploymentsOK(t *testing.T) {
	env := newTestEngine(t)
	req1 := happyReq()
	req2 := happyReq()
	req2.DeploymentID = "app-2"
	op1, err := env.e.Create(context.Background(), req1)
	if err != nil {
		t.Fatalf("Create 1: %v", err)
	}
	op2, err := env.e.Create(context.Background(), req2)
	if err != nil {
		t.Fatalf("Create 2: %v", err)
	}
	done1 := waitForOpAdvancing(t, env, op1.ID)
	done2 := waitForOpAdvancing(t, env, op2.ID)
	if done1.State != apitypes.OpSucceeded || done2.State != apitypes.OpSucceeded {
		t.Fatalf("op states = %s/%s, want succeeded/succeeded", done1.State, done2.State)
	}
	cs, _, _, _ := env.fake.Counts()
	if cs != 4 {
		t.Fatalf("containers = %d, want 4", cs)
	}
}

// guide §15.3: a successful create appends deployment.created.
func TestCreate_EmitsDeploymentCreated(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, happyReq())
	evs, err := env.st.EventsSince(context.Background(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range evs {
		if e.Type == apitypes.EventDeploymentCreated && e.DeploymentID == "app-1" {
			return
		}
	}
	t.Fatalf("no deployment.created event among %d events", len(evs))
}
