// SPDX-License-Identifier: Apache-2.0

package deployments

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// execBody builds an exec body with the given extra fields.
func execBody(extra string) string {
	return `{"service":"web","cmd":["echo","hi"]` + extra + `}`
}

func TestExec_DisabledByDefaultRefused(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.do(env.signer(), "POST", "/v1/deployments/app-1/exec", []byte(execBody("")))
	if status != http.StatusForbidden {
		t.Fatalf("status: got %d, want 403 (body %s)", status, body)
	}
	var eb apitypes.ErrorBody
	if err := json.Unmarshal([]byte(body), &eb); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if eb.Error.Code != apierr.Forbidden {
		t.Fatalf("code: got %q, want %q", eb.Error.Code, apierr.Forbidden)
	}
	if eb.Error.Details["reason"] != "feature_disabled" {
		t.Fatalf("details.reason: got %v, want feature_disabled", eb.Error.Details["reason"])
	}
	if env.eng.execCalls != 0 {
		t.Fatalf("engine Exec calls: got %d, want 0", env.eng.execCalls)
	}
}

func TestExec_EnabledRequiresLocalAndFleetFlag(t *testing.T) {
	env := newTestEnv(t)
	body := []byte(execBody(""))

	// Fleet flag alone, local disabled: refused.
	env.feat.fleet = true
	status, _ := env.do(env.signer(), "POST", "/v1/deployments/app-1/exec", body)
	if status != http.StatusForbidden {
		t.Fatalf("fleet alone: got %d, want 403", status)
	}

	// Local alone, fleet disabled: refused.
	env.feat.fleet = false
	env.feat.local = true
	status, _ = env.do(env.signer(), "POST", "/v1/deployments/app-1/exec", body)
	if status != http.StatusForbidden {
		t.Fatalf("local alone: got %d, want 403", status)
	}

	// Both: allowed.
	env.feat.fleet = true
	status, _ = env.do(env.signer(), "POST", "/v1/deployments/app-1/exec", body)
	if status != http.StatusAccepted {
		t.Fatalf("both: got %d, want 202", status)
	}
}

func TestExec_AdminOnlyReadOnlyForbidden(t *testing.T) {
	env := newTestEnv(t)
	env.feat.local = true
	env.feat.fleet = true
	status, body := env.do(env.roSigner(), "POST", "/v1/deployments/app-1/exec", []byte(execBody("")))
	assertError(t, status, body, wantErr{status: http.StatusForbidden, code: apierr.Forbidden})
}

func TestExec_ValidatesBody(t *testing.T) {
	env := newTestEnv(t)
	env.feat.local = true
	env.feat.fleet = true

	// service required.
	status, body := env.do(env.signer(), "POST", "/v1/deployments/app-1/exec", []byte(`{"cmd":["echo","hi"]}`))
	assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidRequest, param: "service"})

	// cmd missing.
	status, body = env.do(env.signer(), "POST", "/v1/deployments/app-1/exec", []byte(`{"service":"web"}`))
	assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidRequest, param: "cmd"})

	// cmd empty array.
	status, body = env.do(env.signer(), "POST", "/v1/deployments/app-1/exec", []byte(`{"service":"web","cmd":[]}`))
	assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidRequest, param: "cmd"})

	// cmd as a string is invalid_body.
	status, body = env.do(env.signer(), "POST", "/v1/deployments/app-1/exec", []byte(`{"service":"web","cmd":"echo hi"}`))
	assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidBody})

	// timeout_s 0, negative and 301 are invalid_request.
	for _, bad := range []string{`"timeout_s":0`, `"timeout_s":-1`, `"timeout_s":301`} {
		status, body = env.do(env.signer(), "POST", "/v1/deployments/app-1/exec", []byte(execBody(","+bad)))
		assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidRequest, param: "timeout_s"})
	}

	// max_output_bytes 0, negative and 1 MiB+1 are invalid_request.
	for _, bad := range []string{`"max_output_bytes":0`, `"max_output_bytes":-1`, `"max_output_bytes":1048577`} {
		status, body = env.do(env.signer(), "POST", "/v1/deployments/app-1/exec", []byte(execBody(","+bad)))
		assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidRequest, param: "max_output_bytes"})
	}

	// Unknown fields are invalid_body.
	status, body = env.do(env.signer(), "POST", "/v1/deployments/app-1/exec", []byte(execBody(`,"shell":true`)))
	assertError(t, status, body, wantErr{status: http.StatusBadRequest, code: apierr.InvalidBody})
}

func TestExec_202OperationKindDeploymentExec(t *testing.T) {
	env := newTestEnv(t)
	env.feat.local = true
	env.feat.fleet = true
	status, hdr, body := env.doFull(env.signer(), "POST", "/v1/deployments/app-1/exec", []byte(execBody("")))
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, body)
	}
	if loc := hdr.Get("Location"); loc != "/v1/operations/"+opID("e") {
		t.Fatalf("Location: got %q, want /v1/operations/%s", loc, opID("e"))
	}
	var op apitypes.Operation
	if err := json.Unmarshal([]byte(body), &op); err != nil {
		t.Fatalf("decode operation: %v", err)
	}
	if op.Kind != apitypes.OpDeploymentExec {
		t.Fatalf("kind: got %q, want %q", op.Kind, apitypes.OpDeploymentExec)
	}
	if op.DeploymentID != "app-1" {
		t.Fatalf("deployment_id: got %q, want app-1", op.DeploymentID)
	}
}

func TestExec_ResultShape(t *testing.T) {
	env := newTestEnv(t)
	env.feat.local = true
	env.feat.fleet = true
	env.ops.waitFn = func(ctx context.Context, id string, max time.Duration) (apitypes.Operation, bool, error) {
		return apitypes.Operation{ID: id, State: apitypes.OpSucceeded, DeploymentID: "app-1",
			Result: json.RawMessage(`{"exit_code":0,"stdout":"hi\n","stderr":"","truncated":false,"timed_out":false}`)}, true, nil
	}
	status, body := env.do(env.signer(), "POST", "/v1/deployments/app-1/exec?wait=true", []byte(execBody("")))
	if status != http.StatusOK {
		t.Fatalf("status: got %d, want 200 (body %s)", status, body)
	}
	var op apitypes.Operation
	if err := json.Unmarshal([]byte(body), &op); err != nil {
		t.Fatalf("decode operation: %v", err)
	}
	var res apitypes.ExecResult
	if err := json.Unmarshal(op.Result, &res); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if res.ExitCode != 0 || res.Stdout != "hi\n" || res.Stderr != "" || res.Truncated || res.TimedOut {
		t.Fatalf("result: %+v", res)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(op.Result, &keys); err != nil {
		t.Fatalf("decode result keys: %v", err)
	}
	for _, k := range []string{"exit_code", "stdout", "stderr", "truncated", "timed_out"} {
		if _, ok := keys[k]; !ok {
			t.Errorf("result missing key %q: %s", k, op.Result)
		}
	}
	if len(keys) != 5 {
		t.Fatalf("result keys: got %d, want exactly 5 (%s)", len(keys), op.Result)
	}
}

func TestExec_CmdNotInterpretedByShell(t *testing.T) {
	env := newTestEnv(t)
	env.feat.local = true
	env.feat.fleet = true
	status, body := env.do(env.signer(), "POST", "/v1/deployments/app-1/exec", []byte(`{"service":"web","cmd":["sh","-c","echo hi"]}`))
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, body)
	}
	if len(env.eng.lastExec.Cmd) != 3 {
		t.Fatalf("cmd: got %v, want 3 elements", env.eng.lastExec.Cmd)
	}
	if env.eng.lastExec.Cmd[0] != "sh" || env.eng.lastExec.Cmd[1] != "-c" || env.eng.lastExec.Cmd[2] != "echo hi" {
		t.Fatalf("cmd: got %v, want [sh -c \"echo hi\"]", env.eng.lastExec.Cmd)
	}
}

func TestExec_UnknownServiceIs404(t *testing.T) {
	env := newTestEnv(t)
	env.feat.local = true
	env.feat.fleet = true
	env.eng.execFn = func(ctx context.Context, id string, req apitypes.ExecRequest) (apitypes.Operation, error) {
		return apitypes.Operation{}, apierr.NewCode(apierr.NotFound, "unknown service").
			WithDetails("parameter", "service")
	}
	status, body := env.do(env.signer(), "POST", "/v1/deployments/app-1/exec", []byte(execBody("")))
	assertError(t, status, body, wantErr{status: http.StatusNotFound, code: apierr.NotFound, param: "service"})
}

func TestExec_OutputNeverLogged(t *testing.T) {
	env := newTestEnv(t)
	env.feat.local = true
	env.feat.fleet = true
	status, body := env.do(env.signer(), "POST", "/v1/deployments/app-1/exec", []byte(execBody("")))
	if status != http.StatusAccepted {
		t.Fatalf("status: got %d, want 202 (body %s)", status, body)
	}
	// The response carries only the operation; the command and any
	// output must not appear in it.
	if strings.Contains(body, "echo") || strings.Contains(body, "hi") {
		t.Fatalf("response leaks the command: %s", body)
	}
}
