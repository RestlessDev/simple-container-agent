// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// execSteps is the exec pipeline: run the command, report the result.
var execSteps = []string{"exec"}

// execTimeoutDefault and execOutputDefault mirror the guide §11.6
// defaults; the HTTP handler validates and applies them, the engine
// re-applies them defensively for direct callers.
const (
	execTimeoutDefault = 30
	execOutputDefault  = 65536
)

// Exec runs one command in a service's container (guide §11.6). The
// command is an argv array; nothing is interpolated into a shell. The
// operation result is apitypes.ExecResult. The command output is never
// logged: it is only stored in the operation result.
func (e *Engine) Exec(ctx context.Context, id string, req apitypes.ExecRequest) (apitypes.Operation, error) {
	if !apitypes.IDPattern.MatchString(id) {
		return apitypes.Operation{}, apierr.NewCode(apierr.InvalidRequest,
			"invalid deployment_id").
			WithDetails("parameter", "deployment_id")
	}
	if err := e.requireNoInFlight(ctx, id); err != nil {
		return apitypes.Operation{}, err
	}
	if err := e.requireDeployment(ctx, id); err != nil {
		return apitypes.Operation{}, err
	}
	if err := e.requireService(ctx, id, req.Service); err != nil {
		return apitypes.Operation{}, err
	}
	containerID, err := e.execContainer(ctx, id, req.Service)
	if err != nil {
		return apitypes.Operation{}, err
	}
	op, err := e.deps.Ops.Start(ctx, id, apitypes.OpDeploymentExec, execSteps...)
	if err != nil {
		return apitypes.Operation{}, err
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.locks.Lock(id)
		defer e.locks.Unlock(id)
		e.runExec(op.ID, id, req, containerID)
	}()
	return op, nil
}

// execContainer resolves the service to its container id. A service
// that exists in the spec but has no container (never created, or
// stopped with the container removed) is a conflict: there is nothing
// to exec in.
func (e *Engine) execContainer(ctx context.Context, depID, service string) (string, error) {
	svcs, err := e.deps.Store.ListServices(ctx, depID)
	if err != nil {
		return "", err
	}
	for _, s := range svcs {
		if s.Name == service {
			if s.ContainerID == "" {
				return "", apierr.NewCode(apierr.Conflict, "service is not running")
			}
			return s.ContainerID, nil
		}
	}
	return "", apierr.NewCode(apierr.NotFound, "unknown service").
		WithDetails("parameter", "service")
}

// runExec executes the command on a detached context and stores the
// result. The output is written only into the operation result.
func (e *Engine) runExec(opID, depID string, req apitypes.ExecRequest, containerID string) {
	ctx, cancel := context.WithCancel(e.baseCtx)
	defer cancel()
	timeout := time.Duration(execTimeoutDefault) * time.Second
	if req.TimeoutS != nil && *req.TimeoutS > 0 {
		timeout = time.Duration(*req.TimeoutS) * time.Second
	}
	maxOut := execOutputDefault
	if req.MaxOutputBytes != nil && *req.MaxOutputBytes > 0 {
		maxOut = *req.MaxOutputBytes
	}
	res, err := e.deps.Podman.Exec(ctx, containerID, podman.ExecSpec{
		Cmd:       req.Cmd,
		Timeout:   timeout,
		MaxOutput: maxOut,
	})
	if ctx.Err() != nil {
		// Shutdown. The client may still have returned a (partial) result
		// without an error; the command did not run to its end.
		err = ops.ErrInterrupted()
	}
	if err != nil {
		if ferr := e.deps.Ops.Fail(ctx, opID, err); ferr != nil {
			e.deps.Log.Error("ops fail", "op", opID, "err", ferr)
		}
		return
	}
	result := apitypes.ExecResult{
		ExitCode:  res.ExitCode,
		Stdout:    string(res.Stdout),
		Stderr:    string(res.Stderr),
		Truncated: res.Truncated,
		TimedOut:  res.TimedOut,
	}
	if err := e.deps.Ops.Succeed(ctx, opID, result); err != nil {
		e.deps.Log.Error("ops succeed", "op", opID, "err", err)
	}
}
