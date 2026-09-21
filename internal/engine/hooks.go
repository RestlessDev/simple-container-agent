// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/compose/translate"
	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// hookMaxOutput caps each output stream of a post-deploy script
// (guide §11.2).
const hookMaxOutput = 64 << 10

// HookTrigger identifies what started the hooks run.
type HookTrigger int

const (
	TriggerCreate HookTrigger = iota
	TriggerStart
	TriggerUpdate
)

// HookResult is the outcome of one post-deploy script.
type HookResult struct {
	Service   string        `json:"service"`
	ExitCode  int           `json:"exit_code"`
	Stdout    string        `json:"stdout"`
	Stderr    string        `json:"stderr"`
	Truncated bool          `json:"truncated"`
	TimedOut  bool          `json:"timed_out"`
	Duration  time.Duration `json:"-"`
	Status    string        `json:"status"` // succeeded|failed|skipped
	Warning   string        `json:"warning,omitempty"`
}

// ToAPI returns the deployment-object form {service,status,exit_code}.
func (r HookResult) ToAPI() apitypes.PostDeployResult {
	code := r.ExitCode
	return apitypes.PostDeployResult{Service: r.Service, Status: r.Status, ExitCode: &code}
}

// hookKey is hex(sha256(service + "\x00" + script)): the hook_runs key
// component, so reordering hooks does not re-run them and editing a
// script does.
func hookKey(service, script string) string {
	sum := sha256.Sum256([]byte(service + "\x00" + script))
	return hex.EncodeToString(sum[:])
}

// runHooks runs the post-deploy steps in listed order, after the target
// service is ready (healthy when it has a healthcheck). It stops at the
// first failing fail_deployment step, stopping the stack so a runaway
// process dies with its container)Skip.
func (e *Engine) runHooks(ctx context.Context, r *run, steps []apitypes.PostDeployStep, trigger HookTrigger) ([]HookResult, error) {
	results := make([]HookResult, 0, len(steps))
	for _, h := range steps {
		if h.Run != "every_start" {
			key := hookKey(h.Service, h.Script)
			ran, err := e.deps.Store.HookRan(ctx, r.depID, key)
			if err != nil {
				return results, err
			}
			if ran {
				results = append(results, HookResult{Service: h.Service, Status: "skipped"})
				continue
			}
		}
		res, err := e.runHook(ctx, r, h)
		if err != nil {
			return results, err
		}
		if res.Status == "failed" && h.OnFailure == "ignore" {
			if res.TimedOut {
				res.Warning = "hook_timeout_process_may_linger"
			} else {
				res.Warning = fmt.Sprintf("post_deploy[%s] failed (exit %d)", h.Service, res.ExitCode)
			}
		}
		results = append(results, res)
		if res.Status == "succeeded" {
			key := hookKey(h.Service, h.Script)
			if err := e.deps.Store.RecordHookRun(ctx, r.depID, key); err != nil {
				return results, err
			}
		}
		if res.Status == "failed" && h.OnFailure == "fail_deployment" {
			e.stopStack(ctx, r)
			ae := apierr.NewCode(apierr.PostDeployFailed, "post-deploy script failed").
				WithDetails("service", h.Service)
			if res.TimedOut {
				ae = ae.WithDetails("timed_out", true)
			} else {
				ae = ae.WithDetails("exit_code", res.ExitCode)
			}
			return results, ae
		}
	}
	return results, nil
}

// runHook runs one script with sh -c inside the target container. The
// argv is exactly ["sh","-c",<script>]; there is no host-side
// scripting. The timeout uses the injected clock so FakeClock tests
// stay deterministic.
func (e *Engine) runHook(ctx context.Context, r *run, h apitypes.PostDeployStep) (HookResult, error) {
	timeout := time.Duration(apitypes.PostDeployDefaultTimeoutS) * time.Second
	if h.TimeoutS != nil {
		timeout = time.Duration(*h.TimeoutS) * time.Second
	}
	id, ok := r.containerIDs[h.Service]
	if !ok {
		return HookResult{}, apierr.NewCode(apierr.InvalidRequest,
			"unknown post_deploy service").
			WithDetails("parameter", "post_deploy.service")
	}
	// Wait for the target service to be ready: healthy when it has a
	// healthcheck, otherwise running for the grace period. The wait
	// uses the per-service start timeout, not timeout_s.
	if cp := e.containerPlan(r, h.Service); cp != nil {
		if err := e.waitReady(ctx, r, *cp); err != nil {
			return HookResult{}, err
		}
	}
	start := e.deps.Clock.Now()
	type outcome struct {
		res podman.ExecResult
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := e.deps.Podman.Exec(ctx, id, podman.ExecSpec{
			Cmd:       []string{"sh", "-c", h.Script},
			Timeout:   timeout,
			MaxOutput: hookMaxOutput,
		})
		done <- outcome{res, err}
	}()
	select {
	case out := <-done:
		if out.err != nil {
			return HookResult{}, out.err
		}
		res := HookResult{
			Service: h.Service, ExitCode: out.res.ExitCode,
			Stdout: truncateUTF8(out.res.Stdout), Stderr: truncateUTF8(out.res.Stderr),
			Truncated: out.res.Truncated, Duration: e.deps.Clock.Now().Sub(start),
		}
		if res.ExitCode == 0 {
			res.Status = "succeeded"
		} else {
			res.Status = "failed"
		}
		return res, nil
	case <-e.deps.Clock.After(timeout):
		return HookResult{
			Service: h.Service, Status: "failed", TimedOut: true,
			Duration: e.deps.Clock.Now().Sub(start),
		}, nil
	}
}

// containerPlan returns the plan of one service, or nil.
func (e *Engine) containerPlan(r *run, service string) *translate.ContainerPlan {
	if r.plan == nil {
		return nil
	}
	for i := range r.plan.Containers {
		if r.plan.Containers[i].Service == service {
			return &r.plan.Containers[i]
		}
	}
	return nil
}

// stopStack stops every container in reverse start order (best effort),
// so a runaway exec process dies with its container.
func (e *Engine) stopStack(ctx context.Context, r *run) {
	order := make([]string, 0, len(r.containerIDs))
	if r.plan != nil {
		for i := len(r.plan.Containers) - 1; i >= 0; i-- {
			order = append(order, r.plan.Containers[i].Service)
		}
	} else {
		for svc := range r.containerIDs {
			order = append(order, svc)
		}
	}
	for _, svc := range order {
		id := r.containerIDs[svc]
		if id == "" {
			continue
		}
		if err := e.deps.Podman.StopContainer(ctx, id, 10); err != nil {
			e.deps.Log.Warn("stop container after hook failure", "service", svc, "err", err)
		}
	}
}

// truncateUTF8 cuts output at hookMaxOutput bytes and repairs invalid
// UTF-8 at the cut boundary.
func truncateUTF8(b []byte) string {
	if len(b) > hookMaxOutput {
		b = b[:hookMaxOutput]
	}
	return strings.ToValidUTF8(string(b), "\uFFFD")
}

// resultWithHooks merges the post-deploy output into the operation
// result (guide §9.3: "post-deploy script output is included here").
// The deployment object itself only carries {service,status,exit_code}.
func resultWithHooks(d apitypes.Deployment, results []HookResult) any {
	if len(results) == 0 {
		return d
	}
	var m map[string]any
	if err := json.Unmarshal(mustJSON(d), &m); err != nil {
		return d
	}
	m["post_deploy_output"] = results
	return m
}

// hookDetail builds the ops step detail line for one hook.
func hookDetail(res HookResult) string {
	return fmt.Sprintf("%s: %s (exit %d)", res.Service, res.Status, res.ExitCode)
}
