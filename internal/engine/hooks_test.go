// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/compose"
	"github.com/RestlessDev/simple-container-agent/code/internal/compose/translate"
	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

const hookScript = "#!/bin/sh\nset -e\n./migrate.sh\n"

// hookReq is happyReq plus one post-deploy hook on web.
func hookReq(onFailure string) apitypes.DeploymentRequest {
	req := happyReq()
	req.PostDeploy = []apitypes.PostDeployStep{
		{Service: "web", Script: hookScript, OnFailure: onFailure},
	}
	return req
}

// waitServiceContainer polls until the plan-named container of a
// service exists and returns its id.
func waitServiceContainer(t *testing.T, env *testEnv, depID, svc string) string {
	t.Helper()
	prefix := "scagent-" + depID + "-"
	deadline := time.Now().Add(5 * time.Second)
	for {
		containers, err := env.fake.ListContainers(context.Background(), map[string]string{"scagent.deployment": depID})
		if err != nil {
			t.Fatalf("ListContainers: %v", err)
		}
		for _, c := range containers {
			if strings.TrimSuffix(strings.TrimPrefix(c.Name, prefix), "-1") == svc {
				return c.ID
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("container for service %s not created", svc)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// createWithHook runs a create whose hooks are scripted: it waits for
// the containers, sets the exec results, then advances the clock until
// the operation finishes.
func createWithHook(t *testing.T, env *testEnv, req apitypes.DeploymentRequest, execs map[string]podman.ExecResult) state.Operation {
	t.Helper()
	op, err := env.e.Create(context.Background(), req)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	for svc, res := range execs {
		env.fake.SetExecResult(waitServiceContainer(t, env, req.DeploymentID, svc), res)
	}
	return waitForOpAdvancing(t, env, op.ID)
}

// resultOutput decodes the operation result and returns the
// post_deploy_output array.
func resultOutput(t *testing.T, op state.Operation) []HookResult {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(op.ResultJSON, &m); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	var out []HookResult
	if raw, ok := m["post_deploy_output"]; ok {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode post_deploy_output: %v", err)
		}
	}
	return out
}

func TestHook_RunsViaShDashC(t *testing.T) {
	env := newTestEngine(t)
	createWithHook(t, env, hookReq("fail_deployment"), map[string]podman.ExecResult{
		"web": {ExitCode: 0, Stdout: []byte("migrated\n")},
	})
	calls := env.fake.ExecCalls()
	if len(calls) != 1 {
		t.Fatalf("exec calls = %d, want 1", len(calls))
	}
	want := []string{"sh", "-c", hookScript}
	if len(calls[0].Argv) != len(want) {
		t.Fatalf("argv = %q, want %q", calls[0].Argv, want)
	}
	for i := range want {
		if calls[0].Argv[i] != want[i] {
			t.Fatalf("argv = %q, want %q", calls[0].Argv, want)
		}
	}
	if calls[0].ID != waitServiceContainer(t, env, "app-1", "web") {
		t.Fatalf("exec ran in %s, want web container", calls[0].ID)
	}
}

func TestHook_SuccessRecordsOutput(t *testing.T) {
	env := newTestEngine(t)
	op := createWithHook(t, env, hookReq("fail_deployment"), map[string]podman.ExecResult{
		"web": {ExitCode: 0, Stdout: []byte("migrated\n"), Stderr: []byte("warn\n")},
	})
	out := resultOutput(t, op)
	if len(out) != 1 {
		t.Fatalf("post_deploy_output = %+v, want 1 entry", out)
	}
	if out[0].Stdout != "migrated\n" || out[0].Stderr != "warn\n" {
		t.Fatalf("output = %+v, want stdout/stderr", out[0])
	}
	if out[0].Status != "succeeded" || out[0].ExitCode != 0 {
		t.Fatalf("result = %+v, want succeeded exit 0", out[0])
	}
	res := resultDeployment(t, op)
	if len(res.PostDeploy) != 1 {
		t.Fatalf("deployment post_deploy = %+v, want 1 entry", res.PostDeploy)
	}
	if res.PostDeploy[0].Service != "web" || res.PostDeploy[0].Status != "succeeded" || res.PostDeploy[0].ExitCode == nil || *res.PostDeploy[0].ExitCode != 0 {
		t.Fatalf("deployment post_deploy[0] = %+v, want {web succeeded 0}", res.PostDeploy[0])
	}
}

func TestHook_RunsInListedOrder(t *testing.T) {
	env := newTestEngine(t)
	req := threeReq()
	req.PostDeploy = []apitypes.PostDeployStep{
		{Service: "web", Script: "#!/bin/sh\necho web\n", OnFailure: "ignore"},
		{Service: "db", Script: "#!/bin/sh\necho db\n", OnFailure: "ignore"},
		{Service: "cache", Script: "#!/bin/sh\necho cache\n", OnFailure: "ignore"},
	}
	createWithHook(t, env, req, map[string]podman.ExecResult{
		"web": {ExitCode: 0}, "db": {ExitCode: 0}, "cache": {ExitCode: 0},
	})
	calls := env.fake.ExecCalls()
	if len(calls) != 3 {
		t.Fatalf("exec calls = %d, want 3", len(calls))
	}
	containers, err := env.fake.ListContainers(context.Background(), map[string]string{"scagent.deployment": "app-1"})
	if err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	idToSvc := map[string]string{}
	prefix := "scagent-app-1-"
	for _, c := range containers {
		idToSvc[c.ID] = strings.TrimSuffix(strings.TrimPrefix(c.Name, prefix), "-1")
	}
	for i, want := range []string{"web", "db", "cache"} {
		if got := idToSvc[calls[i].ID]; got != want {
			t.Fatalf("exec[%d] = %s, want %s", i, got, want)
		}
	}
}

func TestHook_NonZeroExitFailsWhenOnFailureFailDeployment(t *testing.T) {
	env := newTestEngine(t)
	op := createWithHook(t, env, hookReq("fail_deployment"), map[string]podman.ExecResult{
		"web": {ExitCode: 1, Stderr: []byte("boom")},
	})
	ed := opError(t, op)
	if ed.Code != apierr.PostDeployFailed {
		t.Fatalf("error code = %s, want post_deploy_failed", ed.Code)
	}
	if ed.Details["service"] != "web" {
		t.Fatalf("details.service = %v, want web", ed.Details["service"])
	}
	if ed.Details["exit_code"] != float64(1) {
		t.Fatalf("details.exit_code = %v, want 1", ed.Details["exit_code"])
	}
	// The stack was stopped (so the runaway process dies) and rolled
	// back.
	stopped := false
	for _, c := range env.fake.Calls() {
		if strings.HasPrefix(c, "StopContainer:") {
			stopped = true
		}
	}
	if !stopped {
		t.Fatalf("no StopContainer calls: %v", env.fake.Calls())
	}
	assertRolledBack(t, env, "app-1")
}

func TestHook_NonZeroExitOnlyWarnsWhenIgnore(t *testing.T) {
	env := newTestEngine(t)
	op := createWithHook(t, env, hookReq("ignore"), map[string]podman.ExecResult{
		"web": {ExitCode: 1, Stderr: []byte("boom")},
	})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded (error %s)", op.State, op.ErrorJSON)
	}
	res := resultDeployment(t, op)
	if res.State != apitypes.StateRunning {
		t.Fatalf("deployment state = %s, want running", res.State)
	}
	out := resultOutput(t, op)
	if len(out) != 1 || out[0].Warning == "" {
		t.Fatalf("post_deploy_output = %+v, want a warning", out)
	}
	if !strings.Contains(out[0].Warning, "web") {
		t.Fatalf("warning %q does not name the service", out[0].Warning)
	}
	if res.PostDeploy[0].Status != "failed" || res.PostDeploy[0].ExitCode == nil || *res.PostDeploy[0].ExitCode != 1 {
		t.Fatalf("deployment post_deploy[0] = %+v, want failed exit 1", res.PostDeploy[0])
	}
}

func TestHook_TimeoutMax900Enforced(t *testing.T) {
	env := newTestEngine(t)
	req := hookReq("fail_deployment")
	bad := 901
	req.PostDeploy[0].TimeoutS = &bad
	op := createAndWait(t, env, req)
	ed := opError(t, op)
	if ed.Code != apierr.InvalidRequest {
		t.Fatalf("error code = %s, want invalid_request", ed.Code)
	}
	if ed.Details["parameter"] != "post_deploy[0].timeout_s" {
		t.Fatalf("details.parameter = %v, want post_deploy[0].timeout_s", ed.Details["parameter"])
	}
	assertNoPodmanCalls(t, env)
	assertNoDeploymentRow(t, env, "app-1")
}

func TestHook_OutputTruncatedAt64KiBPerStream(t *testing.T) {
	env := newTestEngine(t)
	op := createWithHook(t, env, hookReq("fail_deployment"), map[string]podman.ExecResult{
		"web": {
			ExitCode:  0,
			Stdout:    bytes.Repeat([]byte("a"), 100<<10),
			Stderr:    bytes.Repeat([]byte("b"), 100<<10),
			Truncated: true,
		},
	})
	out := resultOutput(t, op)
	if len(out) != 1 {
		t.Fatalf("post_deploy_output = %+v, want 1 entry", out)
	}
	if len(out[0].Stdout) != 64<<10 {
		t.Fatalf("stdout = %d bytes, want 64 KiB", len(out[0].Stdout))
	}
	if len(out[0].Stderr) != 64<<10 {
		t.Fatalf("stderr = %d bytes, want 64 KiB", len(out[0].Stderr))
	}
	if !out[0].Truncated {
		t.Fatalf("truncated = false, want true")
	}
}

func TestHook_TruncationKeepsValidUTF8(t *testing.T) {
	env := newTestEngine(t)
	// 65535 'a' + one 'é' (2 bytes) = 65537 bytes; the cut at 64 KiB
	// splits the é.
	op := createWithHook(t, env, hookReq("fail_deployment"), map[string]podman.ExecResult{
		"web": {ExitCode: 0, Stdout: append(bytes.Repeat([]byte("a"), 65535), []byte("é")...)},
	})
	out := resultOutput(t, op)
	if !utf8.ValidString(out[0].Stdout) {
		t.Fatalf("stdout is not valid UTF-8")
	}
	if !strings.HasSuffix(out[0].Stdout, "\uFFFD") {
		t.Fatalf("stdout does not end with the replacement char: %q", out[0].Stdout[len(out[0].Stdout)-8:])
	}
}

func TestHook_UnknownServiceRejectedAtValidate(t *testing.T) {
	env := newTestEngine(t)
	req := hookReq("fail_deployment")
	req.PostDeploy[0].Service = "nope"
	op := createAndWait(t, env, req)
	ed := opError(t, op)
	if ed.Code != apierr.InvalidRequest {
		t.Fatalf("error code = %s, want invalid_request", ed.Code)
	}
	if ed.Details["parameter"] != "post_deploy[0].service" {
		t.Fatalf("details.parameter = %v, want post_deploy[0].service", ed.Details["parameter"])
	}
	assertNoPodmanCalls(t, env)
	assertNoDeploymentRow(t, env, "app-1")
}

func TestHook_WaitsForAllContainersStarted(t *testing.T) {
	env := newTestEngine(t)
	createWithHook(t, env, hookReq("fail_deployment"), map[string]podman.ExecResult{
		"web": {ExitCode: 0},
	})
	calls := env.fake.Calls()
	lastStart := -1
	execAt := -1
	for i, c := range calls {
		if strings.HasPrefix(c, "StartContainer:") {
			lastStart = i
		}
		if strings.HasPrefix(c, "Exec:") {
			execAt = i
		}
	}
	if execAt < 0 {
		t.Fatalf("no exec call: %v", calls)
	}
	if execAt < lastStart {
		t.Fatalf("exec ran before all containers started: %v", calls)
	}
}

func TestHook_OutputNeverLogged(t *testing.T) {
	env := newTestEngine(t)
	var buf bytes.Buffer
	env.e.deps.Log = slog.New(slog.NewTextHandler(&buf, nil))
	createWithHook(t, env, hookReq("fail_deployment"), map[string]podman.ExecResult{
		"web": {ExitCode: 0, Stdout: []byte("TOP-SECRET-OUTPUT")},
	})
	if strings.Contains(buf.String(), "TOP-SECRET-OUTPUT") {
		t.Fatalf("hook output leaked into the log: %s", buf.String())
	}
}

func TestHook_ErrorCodeIsPostDeployFailed(t *testing.T) {
	env := newTestEngine(t)
	op := createWithHook(t, env, hookReq("fail_deployment"), map[string]podman.ExecResult{
		"web": {ExitCode: 3},
	})
	ed := opError(t, op)
	if ed.Code != apierr.PostDeployFailed {
		t.Fatalf("error code = %s, want post_deploy_failed", ed.Code)
	}
	if strings.HasPrefix(ed.Code, "hook_") {
		t.Fatalf("superseded hook_* code used: %s", ed.Code)
	}
}

// hookRun builds a run over an existing (start:false) deployment with
// the containers started and the plan populated, for direct runHooks
// calls (the start path, task 23).
func hookRun(t *testing.T, env *testEnv, req apitypes.DeploymentRequest) *run {
	t.Helper()
	ctx := context.Background()
	vars := make(map[string]string, len(req.Env))
	for k, v := range req.Env {
		vars[k] = v
	}
	project, err := compose.Parse(ctx, []byte(req.Compose), vars, req.DeploymentID)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	r := &run{e: env.e, ctx: ctx, req: req, depID: req.DeploymentID, project: project, envVars: vars}
	if err := env.e.normalizeProject(r); err != nil {
		t.Fatalf("normalize: %v", err)
	}
	portsMap := map[translate.PortKey]int{}
	for _, svc := range project.Services {
		for _, pp := range svc.Ports {
			portsMap[translate.PortKey{Service: svc.Name, Port: pp.Target, Proto: pp.Protocol}] = 0
		}
	}
	images := make(map[string]string, len(project.Services))
	for _, svc := range project.Services {
		images[svc.Name] = svc.Image
	}
	plan, err := translate.Translate(translate.Input{
		DeploymentID: req.DeploymentID, Revision: 1, Project: project,
		Ports: portsMap, Limits: stackDisk(req), ResolvedImages: images,
		Defaults: env.e.deps.Cfg.Defaults, Log: env.e.deps.Cfg.Logs,
	})
	if err != nil {
		t.Fatalf("translate: %v", err)
	}
	r.plan = plan
	containers, err := env.fake.ListContainers(ctx, map[string]string{"scagent.deployment": req.DeploymentID})
	if err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	r.containerIDs = make(map[string]string, len(containers))
	prefix := "scagent-" + req.DeploymentID + "-"
	for _, c := range containers {
		svc := strings.TrimSuffix(strings.TrimPrefix(c.Name, prefix), "-1")
		r.containerIDs[svc] = c.ID
		env.fake.SetContainerState(c.ID, "running", 0)
	}
	env.clk.Advance(2 * time.Second) // running grace
	return r
}

// setExec scripts the exec result of one service's container.
func setExec(env *testEnv, r *run, svc string, res podman.ExecResult) {
	env.fake.SetExecResult(r.containerIDs[svc], res)
}

// startFalseReq is happyReq with start:false and one hook.
func startFalseReq(onFailure, run string) apitypes.DeploymentRequest {
	req := happyReq()
	start := false
	req.Start = &start
	req.PostDeploy = []apitypes.PostDeployStep{
		{Service: "web", Script: hookScript, OnFailure: onFailure, Run: run},
	}
	return req
}

func TestHook_RunOnceRunsOnlyOnce(t *testing.T) {
	env := newTestEngine(t)
	req := startFalseReq("ignore", "once")
	_ = createAndWait(t, env, req)
	r := hookRun(t, env, req)
	setExec(env, r, "web", podman.ExecResult{ExitCode: 0})

	res1, err := env.e.runHooks(context.Background(), r, req.PostDeploy, TriggerStart)
	if err != nil {
		t.Fatalf("runHooks: %v", err)
	}
	if len(res1) != 1 || res1[0].Status != "succeeded" {
		t.Fatalf("first run = %+v, want succeeded", res1)
	}
	ran, err := env.st.HookRan(context.Background(), "app-1", hookKey("web", hookScript))
	if err != nil {
		t.Fatalf("HookRan: %v", err)
	}
	if !ran {
		t.Fatalf("hook_runs row missing after first run")
	}

	res2, err := env.e.runHooks(context.Background(), r, req.PostDeploy, TriggerStart)
	if err != nil {
		t.Fatalf("runHooks: %v", err)
	}
	if len(res2) != 1 || res2[0].Status != "skipped" {
		t.Fatalf("second run = %+v, want skipped", res2)
	}
	if calls := env.fake.ExecCalls(); len(calls) != 1 {
		t.Fatalf("exec calls = %d, want 1", len(calls))
	}
}

func TestHook_RunOnceIsDefault(t *testing.T) {
	env := newTestEngine(t)
	req := startFalseReq("ignore", "")
	_ = createAndWait(t, env, req)
	r := hookRun(t, env, req)
	setExec(env, r, "web", podman.ExecResult{ExitCode: 0})
	if _, err := env.e.runHooks(context.Background(), r, req.PostDeploy, TriggerStart); err != nil {
		t.Fatalf("runHooks: %v", err)
	}
	res2, err := env.e.runHooks(context.Background(), r, req.PostDeploy, TriggerStart)
	if err != nil {
		t.Fatalf("runHooks: %v", err)
	}
	if res2[0].Status != "skipped" {
		t.Fatalf("second run = %+v, want skipped (default run is once)", res2)
	}
}

func TestHook_EveryStartRunsEachTime(t *testing.T) {
	env := newTestEngine(t)
	req := startFalseReq("ignore", "every_start")
	_ = createAndWait(t, env, req)
	r := hookRun(t, env, req)
	setExec(env, r, "web", podman.ExecResult{ExitCode: 0})
	for i := 0; i < 2; i++ {
		res, err := env.e.runHooks(context.Background(), r, req.PostDeploy, TriggerStart)
		if err != nil {
			t.Fatalf("runHooks %d: %v", i, err)
		}
		if res[0].Status != "succeeded" {
			t.Fatalf("run %d = %+v, want succeeded", i, res)
		}
	}
	if calls := env.fake.ExecCalls(); len(calls) != 2 {
		t.Fatalf("exec calls = %d, want 2", len(calls))
	}
}

func TestHook_ChangedScriptRunsAgainEvenIfOnce(t *testing.T) {
	env := newTestEngine(t)
	req := startFalseReq("ignore", "once")
	_ = createAndWait(t, env, req)
	r := hookRun(t, env, req)
	setExec(env, r, "web", podman.ExecResult{ExitCode: 0})
	if _, err := env.e.runHooks(context.Background(), r, req.PostDeploy, TriggerStart); err != nil {
		t.Fatalf("runHooks: %v", err)
	}
	// One byte changed: new hook key, runs again.
	req2 := req
	req2.PostDeploy = []apitypes.PostDeployStep{
		{Service: "web", Script: hookScript + " ", OnFailure: "ignore", Run: "once"},
	}
	res, err := env.e.runHooks(context.Background(), r, req2.PostDeploy, TriggerStart)
	if err != nil {
		t.Fatalf("runHooks: %v", err)
	}
	if res[0].Status != "succeeded" {
		t.Fatalf("changed script = %+v, want succeeded", res)
	}
	if calls := env.fake.ExecCalls(); len(calls) != 2 {
		t.Fatalf("exec calls = %d, want 2", len(calls))
	}
}

func TestHook_ReorderedHooksDoNotRerun(t *testing.T) {
	env := newTestEngine(t)
	req := threeReq()
	start := false
	req.Start = &start
	req.PostDeploy = []apitypes.PostDeployStep{
		{Service: "web", Script: "#!/bin/sh\necho a\n", OnFailure: "ignore"},
		{Service: "db", Script: "#!/bin/sh\necho b\n", OnFailure: "ignore"},
	}
	_ = createAndWait(t, env, req)
	r := hookRun(t, env, req)
	setExec(env, r, "web", podman.ExecResult{ExitCode: 0})
	setExec(env, r, "db", podman.ExecResult{ExitCode: 0})
	if _, err := env.e.runHooks(context.Background(), r, req.PostDeploy, TriggerStart); err != nil {
		t.Fatalf("runHooks: %v", err)
	}
	reordered := []apitypes.PostDeployStep{req.PostDeploy[1], req.PostDeploy[0]}
	res, err := env.e.runHooks(context.Background(), r, reordered, TriggerStart)
	if err != nil {
		t.Fatalf("runHooks: %v", err)
	}
	if res[0].Status != "skipped" || res[1].Status != "skipped" {
		t.Fatalf("reordered run = %+v, want both skipped", res)
	}
	if calls := env.fake.ExecCalls(); len(calls) != 2 {
		t.Fatalf("exec calls = %d, want 2", len(calls))
	}
}

func TestHook_FailedOnceHookIsNotRecorded(t *testing.T) {
	env := newTestEngine(t)
	req := startFalseReq("ignore", "once")
	_ = createAndWait(t, env, req)
	r := hookRun(t, env, req)
	setExec(env, r, "web", podman.ExecResult{ExitCode: 1})
	res1, err := env.e.runHooks(context.Background(), r, req.PostDeploy, TriggerStart)
	if err != nil {
		t.Fatalf("runHooks: %v", err)
	}
	if res1[0].Status != "failed" {
		t.Fatalf("first run = %+v, want failed", res1)
	}
	ran, err := env.st.HookRan(context.Background(), "app-1", hookKey("web", hookScript))
	if err != nil {
		t.Fatalf("HookRan: %v", err)
	}
	if ran {
		t.Fatalf("failing hook was recorded; the retry would be skipped")
	}
	// The retry runs it again.
	setExec(env, r, "web", podman.ExecResult{ExitCode: 0})
	res2, err := env.e.runHooks(context.Background(), r, req.PostDeploy, TriggerStart)
	if err != nil {
		t.Fatalf("runHooks: %v", err)
	}
	if res2[0].Status != "succeeded" {
		t.Fatalf("retry = %+v, want succeeded", res2)
	}
}

func TestHook_TimeoutDefaults120s(t *testing.T) {
	env := newTestEngine(t)
	req := startFalseReq("fail_deployment", "once")
	_ = createAndWait(t, env, req)
	r := hookRun(t, env, req)
	env.fake.BlockExec(r.containerIDs["web"])
	step := apitypes.PostDeployStep{Service: "web", Script: hookScript, OnFailure: "fail_deployment"}
	done := make(chan hookOutcome, 1)
	go func() {
		res, err := env.e.runHook(context.Background(), r, step)
		done <- hookOutcome{res: []HookResult{res}, err: err}
	}()
	env.clk.BlockUntil(2) // the readiness ticker, then the timeout timer
	env.clk.Advance(119 * time.Second)
	select {
	case <-done:
		t.Fatalf("hook timed out early at 119s")
	case <-time.After(50 * time.Millisecond):
	}
	env.clk.Advance(time.Second)
	out := <-done
	if out.err != nil {
		t.Fatalf("runHook: %v", out.err)
	}
	if !out.res[0].TimedOut {
		t.Fatalf("result = %+v, want TimedOut at 120s", out.res[0])
	}
	env.fake.ReleaseExec(r.containerIDs["web"])
}

func TestHook_TimeoutStopsStackWhenFailDeployment(t *testing.T) {
	env := newTestEngine(t)
	req := startFalseReq("fail_deployment", "once")
	_ = createAndWait(t, env, req)
	r := hookRun(t, env, req)
	env.fake.BlockExec(r.containerIDs["web"])
	done := make(chan hookOutcome, 1)
	go func() {
		res, err := env.e.runHooks(context.Background(), r, req.PostDeploy, TriggerStart)
		done <- hookOutcome{res, err}
	}()
	env.clk.BlockUntil(2) // the readiness ticker, then the timeout timer
	env.clk.Advance(120 * time.Second)
	out := <-done
	var ae *apierr.Error
	if !errors.As(out.err, &ae) || ae.Code != apierr.PostDeployFailed {
		t.Fatalf("err = %v, want post_deploy_failed", out.err)
	}
	if ae.Details["timed_out"] != true {
		t.Fatalf("details.timed_out = %v, want true", ae.Details["timed_out"])
	}
	stopped := false
	for _, c := range env.fake.Calls() {
		if strings.HasPrefix(c, "StopContainer:") {
			stopped = true
		}
	}
	if !stopped {
		t.Fatalf("stack not stopped on fail_deployment timeout: %v", env.fake.Calls())
	}
	env.fake.ReleaseExec(r.containerIDs["web"])
}

func TestHook_TimeoutAbandonedWhenIgnore(t *testing.T) {
	env := newTestEngine(t)
	req := startFalseReq("ignore", "once")
	_ = createAndWait(t, env, req)
	r := hookRun(t, env, req)
	env.fake.BlockExec(r.containerIDs["web"])
	done := make(chan hookOutcome, 1)
	go func() {
		res, err := env.e.runHooks(context.Background(), r, req.PostDeploy, TriggerStart)
		done <- hookOutcome{res, err}
	}()
	env.clk.BlockUntil(2) // the readiness ticker, then the timeout timer
	env.clk.Advance(120 * time.Second)
	out := <-done
	if out.err != nil {
		t.Fatalf("runHooks: %v", out.err)
	}
	if len(out.res) != 1 || !out.res[0].TimedOut {
		t.Fatalf("result = %+v, want TimedOut", out.res)
	}
	if out.res[0].Warning != "hook_timeout_process_may_linger" {
		t.Fatalf("warning = %q, want hook_timeout_process_may_linger", out.res[0].Warning)
	}
	for _, c := range env.fake.Calls() {
		if strings.HasPrefix(c, "StopContainer:") {
			t.Fatalf("stack stopped on ignore timeout: %v", env.fake.Calls())
		}
	}
	env.fake.ReleaseExec(r.containerIDs["web"])
}

func TestHook_WaitsForServiceHealthyFirst(t *testing.T) {
	env := newTestEngine(t)
	req := healthReq()
	start := false
	req.Start = &start
	req.PostDeploy = []apitypes.PostDeployStep{
		{Service: "db", Script: hookScript, OnFailure: "ignore"},
	}
	_ = createAndWait(t, env, req)
	r := hookRun(t, env, req)
	setExec(env, r, "db", podman.ExecResult{ExitCode: 0})
	done := make(chan hookOutcome, 1)
	go func() {
		res, err := env.e.runHooks(context.Background(), r, req.PostDeploy, TriggerStart)
		done <- hookOutcome{res, err}
	}()
	env.clk.BlockUntil(1) // the health poll ticker
	env.clk.Advance(time.Second)
	env.fake.SetHealth(r.containerIDs["db"], "healthy")
	env.clk.Advance(time.Second)
	out := <-done
	if out.err != nil {
		t.Fatalf("runHooks: %v", out.err)
	}
	if len(out.res) != 1 || out.res[0].Status != "succeeded" {
		t.Fatalf("result = %+v, want succeeded after healthy", out.res)
	}
	if calls := env.fake.ExecCalls(); len(calls) != 1 {
		t.Fatalf("exec calls = %d, want 1", len(calls))
	}
}

// hookOutcome is the result of a runHooks/runHook call from a
// goroutine.
type hookOutcome struct {
	res []HookResult
	err error
}
