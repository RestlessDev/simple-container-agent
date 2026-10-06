// SPDX-License-Identifier: Apache-2.0

package backupapi

import (
	"context"
	"net/http"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/backup"
	"github.com/RestlessDev/simple-container-agent/internal/backup/archive"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Deps is the narrow set of dependencies the backup handlers need. No
// handler touches Podman directly; the orchestrator sits behind Backup.
type Deps struct {
	Backup  BackupRunner
	Ops     OpsAPI
	State   DeploymentState
	Targets TargetStore
}

// BackupRunner performs a backup (the orchestrator in production).
type BackupRunner interface {
	RunToBackup(ctx context.Context, req backup.BackupRequest) (*backup.BackupResult, error)
}

// OpsAPI creates, steps and finishes long-running operations.
type OpsAPI interface {
	Start(ctx context.Context, depID, kind string, steps ...string) (apitypes.Operation, error)
	Step(ctx context.Context, id, name, st, detail string) error
	Succeed(ctx context.Context, id string, result any) error
	Fail(ctx context.Context, id string, err error) error
}

// DeploymentState reads a deployment row and records last backup time.
type DeploymentState interface {
	GetDeployment(ctx context.Context, id string) (state.Deployment, error)
	SetLastBackupAt(ctx context.Context, depID string, at time.Time) error
}

// TargetStore reads and writes configured backup targets.
type TargetStore interface {
	Get(ctx context.Context, name string) (backup.Target, error)
	All(ctx context.Context) ([]backup.Target, error)
	Put(ctx context.Context, name string, t backup.Target, sealed apitypes.SealedValue) error
}

type handlers struct{ d Deps }

// create handles POST /v1/deployments/{id}/backups (guide §16.3): a
// long-running operation that snapshots the stack to the named target.
func (h *handlers) create(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	var req apitypes.BackupRequest
	if !apiserver.DecodeJSON(w, r, &req) {
		return
	}
	if req.Consistency == "" {
		req.Consistency = backup.ConsistencyStop
	}
	if req.Consistency != backup.ConsistencyStop &&
		req.Consistency != backup.ConsistencyHooks &&
		req.Consistency != backup.ConsistencyLive {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest,
			"consistency must be stop, hooks or live").WithDetails("parameter", "consistency"))
		return
	}
	if req.Target == "" {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest,
			"target is required").WithDetails("parameter", "target"))
		return
	}
	if _, err := h.d.Targets.Get(r.Context(), req.Target); err != nil {
		apiserver.WriteError(w, r, targetErr(err))
		return
	}

	op, err := h.d.Ops.Start(r.Context(), id, apitypes.OpBackupCreate, "snapshot", "upload", "manifest")
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}

	recipients := toArchiveRecipients(req.Recipients)
	go h.runBackupOp(r.Context(), op, id, req, recipients)

	writeOperation(w, r, op)
}

// runBackupOp executes a backup against a background operation and
// finishes it (Succeed/Fail) and records last_backup_at on success.
func (h *handlers) runBackupOp(bctx context.Context, op apitypes.Operation, id string, req apitypes.BackupRequest, recipients []archive.Recipient) {
	res, rerr := h.d.Backup.RunToBackup(bctx, backup.BackupRequest{
		DeploymentID: id,
		Target:       req.Target,
		Consistency:  req.Consistency,
		Recipients:   recipients,
		Note:         req.Note,
	})
	if rerr != nil {
		_ = h.d.Ops.Fail(bctx, op.ID, rerr)
		return
	}
	_ = h.d.Ops.Step(bctx, op.ID, "manifest", "completed", "")
	_ = h.d.Ops.Succeed(bctx, op.ID, map[string]any{
		"backup_id":  res.BackupID,
		"target":     res.Target,
		"bytes":      res.Bytes,
		"volumes":    res.Volumes,
		"duration_s": res.DurationS,
		"restarted":  res.Restarted,
	})
	if h.d.State != nil {
		_ = h.d.State.SetLastBackupAt(context.Background(), id, time.Now().UTC())
	}
}

// verify handles POST /v1/deployments/{id}/backups/verify (guide §16.6).
// The verification engine (download + decrypt to nowhere) is provided by
// the restore work; until then the route answers 503 not_ready.
func (h *handlers) verify(w http.ResponseWriter, r *http.Request) {
	apiserver.WriteError(w, r, apierr.NewCode(apierr.NotReady,
		"backup verification is not available yet"))
}

// list handles GET /v1/deployments/{id}/backups (guide §16.5). Object
// discovery on the target is provided by task 45/46; until then 503.
func (h *handlers) list(w http.ResponseWriter, r *http.Request) {
	apiserver.WriteError(w, r, apierr.NewCode(apierr.NotReady,
		"backup listing is not available yet"))
}

// delete handles DELETE /v1/deployments/{id}/backups/{backup_id}
// (guide §16.5). Implemented by task 45/46; until then 503.
func (h *handlers) delete(w http.ResponseWriter, r *http.Request) {
	apiserver.WriteError(w, r, apierr.NewCode(apierr.NotReady,
		"backup deletion is not available yet"))
}

func writeOperation(w http.ResponseWriter, r *http.Request, op apitypes.Operation) {
	w.Header().Set("Location", "/v1/operations/"+op.ID)
	apiserver.WriteJSON(w, http.StatusAccepted, op)
}

func targetErr(err error) error {
	return apierr.NewCode(apierr.NotFound, "target not found")
}

func pathID(r *http.Request) (string, error) {
	id := r.PathValue("id")
	if !apitypes.IDPattern.MatchString(id) {
		return "", apierr.NewCode(apierr.InvalidRequest, "invalid deployment_id").
			WithDetails("parameter", "deployment_id")
	}
	return id, nil
}

func toArchiveRecipients(rs []apitypes.Recipient) []archive.Recipient {
	out := make([]archive.Recipient, 0, len(rs))
	for _, rr := range rs {
		out = append(out, archive.Recipient{KeyID: rr.KID})
	}
	return out
}
