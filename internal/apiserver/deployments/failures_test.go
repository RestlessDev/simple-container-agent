// SPDX-License-Identifier: Apache-2.0

package deployments

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/engine"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// writes are the routes that start an operation.
var writes = []struct{ method, path, body string }{
	{"POST", "/v1/deployments", createBody("")},
	{"PUT", "/v1/deployments/app-1", createBody("")},
	{"PATCH", "/v1/deployments/app-1", "{}"},
	{"PUT", "/v1/deployments/app-1/hostnames", `{"hostnames":[]}`},
	{"POST", "/v1/deployments/app-1/redeploy", ""},
	{"POST", "/v1/deployments/app-1/start", ""},
	{"POST", "/v1/deployments/app-1/stop", ""},
	{"POST", "/v1/deployments/app-1/restart", ""},
	{"DELETE", "/v1/deployments/app-1", ""},
	{"POST", "/v1/deployments/app-1/exec", `{"service":"web","cmd":["true"]}`},
}

func newWriteEnv(t *testing.T) *testEnv {
	t.Helper()
	env := newTestEnv(t)
	env.feat.local, env.feat.fleet = true, true
	return env
}

func (e *testEnv) send(method, path, body string) (int, string) {
	ct := map[string]string{}
	if body != "" {
		ct["Content-Type"] = "application/json"
	}
	return e.doCT(e.sg, method, path, []byte(body), ct)
}

// The error of a refused operation reaches the caller with its status.
func TestWrites_EngineErrors(t *testing.T) {
	gone := apierr.NewCode(apierr.NotFound, "no such deployment")
	fail := func() (apitypes.Operation, error) { return apitypes.Operation{}, gone }
	env := newWriteEnv(t)
	e := env.eng
	e.createFn = func(context.Context, apitypes.DeploymentRequest) (apitypes.Operation, error) { return fail() }
	e.updateFn = func(context.Context, string, apitypes.DeploymentRequest, engine.UpdateOptions) (apitypes.Operation, error) {
		return fail()
	}
	e.patchFn = func(context.Context, string, apitypes.DeploymentPatch) (apitypes.Operation, error) { return fail() }
	e.hostnamesFn = func(context.Context, string, apitypes.HostnamesRequest) (apitypes.Operation, error) { return fail() }
	e.redeployFn = func(context.Context, string, string, bool) (apitypes.Operation, error) { return fail() }
	e.startFn = func(context.Context, string, string) (apitypes.Operation, error) { return fail() }
	e.stopFn = func(context.Context, string, string, int) (apitypes.Operation, error) { return fail() }
	e.restartFn = e.startFn
	e.deleteFn = func(context.Context, string, engine.DeleteOptions) (apitypes.Operation, error) { return fail() }
	e.execFn = func(context.Context, string, apitypes.ExecRequest) (apitypes.Operation, error) { return fail() }
	for _, w := range writes {
		if status, body := env.send(w.method, w.path, w.body); status != http.StatusNotFound {
			t.Errorf("%s %s: %d %s, want 404", w.method, w.path, status, body)
		}
	}
}

func TestWrites_Wait(t *testing.T) {
	broken := errors.New("database closed")
	for name, c := range map[string]struct {
		op   apitypes.Operation
		done bool
		err  error
		want int
	}{
		"broken":  {err: broken, want: 500},
		"running": {want: 202},
		"failed":  {op: apitypes.Operation{State: apitypes.OpFailed}, done: true, want: 500},
	} {
		env := newWriteEnv(t)
		env.ops.waitFn = func(context.Context, string, time.Duration) (apitypes.Operation, bool, error) {
			return c.op, c.done, c.err
		}
		for _, w := range writes {
			status, body := env.send(w.method, w.path+"?wait=true", w.body)
			if status != c.want || strings.Contains(body, broken.Error()) {
				t.Errorf("%s: %s %s: %d %s, want %d without the cause", name, w.method, w.path, status, body, c.want)
			}
		}
	}
	env := newWriteEnv(t)
	for _, w := range writes {
		if status, body := env.send(w.method, w.path+"?wait=maybe", w.body); status != http.StatusBadRequest {
			t.Errorf("%s %s?wait=maybe: %d %s", w.method, w.path, status, body)
		}
		// An unusable id never reaches the engine.
		if path := strings.Replace(w.path, "app-1", "App_1", 1); path != w.path {
			if status, _ := env.send(w.method, path, w.body); status != http.StatusBadRequest {
				t.Errorf("%s %s: status %d", w.method, path, status)
			}
		}
	}
}

func TestReads_Failures(t *testing.T) {
	broken := errors.New("database closed")
	env := newTestEnv(t)
	env.st.listFn = func(context.Context, ListFilter) ([]apitypes.DeploymentSummary, string, error) {
		return nil, "", broken
	}
	env.st.getFn = func(context.Context, string, bool) (apitypes.Deployment, error) { return apitypes.Deployment{}, broken }
	env.hn.allFn = func(context.Context) ([]apitypes.HostnameRow, error) { return nil, broken }
	env.eng.dryRunFn = func(context.Context, apitypes.DeploymentRequest) (apitypes.DryRunResult, error) {
		return apitypes.DryRunResult{}, broken
	}
	for _, r := range []struct {
		method, path, body string
		want               int
	}{
		{"GET", "/v1/deployments", "", 500},
		{"GET", "/v1/deployments/app-1", "", 500},
		{"GET", "/v1/deployments/App_1", "", 400},
		{"GET", "/v1/hostnames", "", 500},
		{"GET", "/v1/hostnames/a.example.com", "", 500},
		{"GET", "/v1/hostnames/a_b", "", 400},
		{"POST", "/v1/deployments?dry_run=true", createBody(""), 500},
		{"POST", "/v1/deployments?dry_run=maybe", createBody(""), 400},
		{"POST", "/v1/compose/validate", `{"compose":"x"}`, 500},
		{"POST", "/v1/deployments/app-1/start?wait=true", "", 500},
	} {
		if status, body := env.send(r.method, r.path, r.body); status != r.want || strings.Contains(body, broken.Error()) {
			t.Errorf("%s %s: %d %s, want %d without the cause", r.method, r.path, status, body, r.want)
		}
	}
}

// Damaged columns do not break the answer.
func TestMapper_DamagedColumns(t *testing.T) {
	bad := []byte("[")
	got := toSummary(
		state.Deployment{ID: "app-1", HostnamesJSON: bad, LabelsJSON: bad},
		[]state.Service{{Name: "web", State: "running"}, {Name: "db", State: "exited", Down: true}},
		[]state.PortRow{{Service: "web", GroupsJSON: bad}, {Service: "db", GroupsJSON: []byte(`["edge"]`)}}, "10.0.0.1")
	if got.Hostnames != nil || got.Labels != nil || len(got.ServicesDown) != 1 || got.ServicesDown[0] != "db" || got.Services["web"] != "running" {
		t.Errorf("summary = %+v", got)
	}
	if got.Ports[0].Groups[0] != "default" || got.Ports[1].Groups[0] != "edge" {
		t.Errorf("groups = %+v", got.Ports)
	}
	if lastErrorOf(bad) != nil || lastErrorOf([]byte("null")) != nil {
		t.Error("an error from a damaged column")
	}
	if got := lastErrorOf([]byte(`{"code":"internal"}`)); got == nil || got.Code != "internal" {
		t.Errorf("last error = %+v", got)
	}
}
