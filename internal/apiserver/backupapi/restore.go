// SPDX-License-Identifier: Apache-2.0

package backupapi

import (
	"context"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/backup"
	"github.com/RestlessDev/simple-container-agent/internal/backup/archive"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// RestoreRunner performs a restore (the backup package's Restorer in
// production). The engine behind it is provided at wiring time.
type RestoreRunner interface {
	Restore(ctx context.Context, req backup.RestoreRequest, overrides *apitypes.RestoreOverrides) (*apitypes.Deployment, error)
}

// Restore implements the deploy-restore entry point (guide §16.6): it
// admits the request, unseals the restore data key, starts an operation
// and runs the restore pipeline in the background, then hands the
// operation back so the deployments router can wait on it.
func (h *handlers) Restore(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.Operation, error) {
	rf := req.RestoreFrom
	if rf == nil {
		return apitypes.Operation{}, apierr.NewCode(apierr.InvalidRequest,
			"restore_from is required")
	}
	if h.d.Restorer == nil || h.d.Open == nil {
		return apitypes.Operation{}, apierr.NewCode(apierr.NotReady,
			"restore is not available yet")
	}
	target, err := h.d.Targets.Get(ctx, rf.Target)
	if err != nil {
		return apitypes.Operation{}, apierr.NewCode(apierr.NotFound,
			"target not found")
	}
	_ = target

	dk, err := openRestoreKey(h.d.Open, rf.SealedKey, req.DeploymentID)
	if err != nil {
		return apitypes.Operation{}, apierr.NewCode(apierr.InvalidRequest,
			"could not unseal sealed_key").WithDetails("parameter", "restore_from.sealed_key")
	}

	op, err := h.d.Ops.Start(ctx, req.DeploymentID, apitypes.OpDeploymentRestore,
		"fetch_manifest", "open_key", "verify_manifest", "verify_parts",
		"decrypt_spec", "decrypt_secrets", "admit", "create_skeleton",
		"restore_volumes", "pull_images", "create_stack", "apply_overrides",
		"start", "post_deploy", "reseal")
	if err != nil {
		return apitypes.Operation{}, err
	}

	go h.runRestoreOp(context.WithoutCancel(ctx), op, req, dk)
	return op, nil
}

func (h *handlers) runRestoreOp(bctx context.Context, op apitypes.Operation, req apitypes.DeploymentRequest, dk archive.DataKey) {
	rf := req.RestoreFrom
	overrides := &apitypes.RestoreOverrides{
		Hostnames: req.Hostnames,
		Resources: req.Resources,
		Env:       req.Env,
	}
	dep, rerr := h.d.Restorer.Restore(bctx, backup.RestoreRequest{
		DeploymentID:       req.DeploymentID,
		SourceDeploymentID: rf.SourceDeploymentID,
		Target:             rf.Target,
		BackupID:           rf.BackupID,
		DataKey:            dk,
		Start:              req.Start != nil && *req.Start,
	}, overrides)
	if rerr != nil {
		_ = h.d.Ops.Fail(bctx, op.ID, rerr)
		return
	}
	_ = h.d.Ops.Succeed(bctx, op.ID, map[string]any{
		"deployment_id": dep.DeploymentID,
		"state":         dep.State,
	})
}
