// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// hookStderrMax bounds the stderr quoted in a hook failure.
const hookStderrMax = 200

// RunBackupHooks runs the deployment's services.<name>.backup_hooks of
// one phase ("pre" or "post") in the running containers, services in
// name order (guide §16.3). A pre hook failure stops at the first
// failing service; post hooks all run and their failures are joined. A
// service that is not running is skipped (nothing is writing to it).
func (e *Engine) RunBackupHooks(ctx context.Context, depID, phase string) error {
	dep, err := e.deps.Store.GetDeployment(ctx, depID)
	if err != nil {
		return err
	}
	// The hooks need no secrets: read the stored spec directly so a
	// deployment whose secrets are not held (persist_secrets false)
	// can still be backed up.
	var spec apitypes.DeploymentRequest
	if err := json.Unmarshal(dep.SpecJSON, &spec); err != nil {
		return fmt.Errorf("engine: spec of %s: %w", depID, err)
	}
	names := make([]string, 0, len(spec.Services))
	for n, s := range spec.Services {
		if s.BackupHooks != nil {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	var errs []error
	for _, name := range names {
		h := spec.Services[name].BackupHooks
		argv := h.Pre
		if phase == "post" {
			argv = h.Post
		}
		if len(argv) == 0 {
			continue
		}
		timeout := apitypes.DefaultBackupHookTimeoutS
		if h.TimeoutS != nil {
			timeout = *h.TimeoutS
		}
		err := e.runBackupHook(ctx, depID, name, phase, argv, time.Duration(timeout)*time.Second)
		if err == nil {
			continue
		}
		if phase != "post" {
			return err
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// runBackupHook runs one hook argv in a service's container.
func (e *Engine) runBackupHook(ctx context.Context, depID, service, phase string, argv []string, timeout time.Duration) error {
	cid, err := e.execContainer(ctx, depID, service)
	if err != nil {
		var ae *apierr.Error
		if errors.As(err, &ae) && ae.Code == apierr.Conflict {
			e.deps.Log.Info("backup hook skipped: service not running", "deployment", depID, "service", service, "phase", phase)
			return nil
		}
		return fmt.Errorf("%s %s hook: %w", service, phase, err)
	}
	res, err := e.deps.Podman.Exec(ctx, cid, podman.ExecSpec{Cmd: argv, Timeout: timeout, MaxOutput: 64 << 10})
	switch {
	case errors.Is(err, podman.ErrConflict):
		e.deps.Log.Info("backup hook skipped: container not running", "deployment", depID, "service", service, "phase", phase)
		return nil
	case err != nil:
		return fmt.Errorf("%s %s hook: %w", service, phase, err)
	case res.TimedOut:
		return fmt.Errorf("%s %s hook timed out after %s", service, phase, timeout)
	case res.ExitCode != 0:
		msg := strings.TrimSpace(string(res.Stderr))
		if len(msg) > hookStderrMax {
			msg = msg[len(msg)-hookStderrMax:]
		}
		return fmt.Errorf("%s %s hook exited %d: %s", service, phase, res.ExitCode, msg)
	}
	return nil
}
