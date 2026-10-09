// SPDX-License-Identifier: Apache-2.0

package backupapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/backup"
	"github.com/RestlessDev/simple-container-agent/internal/backup/archive"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/seal"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Deps is the narrow set of dependencies the backup handlers need. No
// handler touches Podman directly; the orchestrator sits behind Backup.
type Deps struct {
	Backup   BackupRunner
	Ops      OpsAPI
	State    DeploymentState
	Targets  TargetStore
	Verifier Verifier
	Restorer RestoreRunner
	Open     func(sv apitypes.SealedValue, aad []byte) ([]byte, error)
	Log      *slog.Logger
}

// BackupRunner performs a backup (the orchestrator in production).
type BackupRunner interface {
	RunToBackup(ctx context.Context, req backup.BackupRequest) (*backup.BackupResult, error)
}

// Verifier validates a backup's manifest and parts (guide §16.6); backed
// by the backup package's Restorer in production.
type Verifier interface {
	Verify(ctx context.Context, req backup.VerifyRequest) (*backup.VerifyResult, error)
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
	// The op outlives the HTTP request: the handler returns 202 (accepted)
	// immediately, so r.Context() is cancelled long before the backup
	// finishes. Running the work on the request context would both abort
	// the snapshot mid-flight AND make the terminal Ops.Fail/Succeed write
	// fail silently, stranding the op in "pending" forever while clients
	// poll. Detach the context so the backup runs to completion.
	opCtx := context.WithoutCancel(r.Context())
	go h.runBackupOp(opCtx, op, id, req, recipients)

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
		if h.d.Log != nil {
			h.d.Log.Error("backup failed", "deployment", id, "op", op.ID, "err", rerr)
		}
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

// verify handles POST /v1/deployments/{id}/backups/verify (guide §16.6):
// it unseals the restore data key, then downloads the backup end to end
// and validates every part without touching live data.
func (h *handlers) verify(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	var req apitypes.VerifyBackupRequest
	if !apiserver.DecodeJSON(w, r, &req) {
		return
	}
	if req.Target == "" {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest,
			"target is required").WithDetails("parameter", "target"))
		return
	}
	if !apitypes.IsBackupID(req.BackupID) {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest,
			"invalid backup_id").WithDetails("parameter", "backup_id"))
		return
	}
	if h.d.Verifier == nil || h.d.Open == nil {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.NotReady,
			"backup verification is not available yet"))
		return
	}
	if _, err := h.d.Targets.Get(r.Context(), req.Target); err != nil {
		apiserver.WriteError(w, r, targetErr(err))
		return
	}
	dk, err := openRestoreKey(h.d.Open, req.SealedKey, id)
	if err != nil {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest,
			"could not unseal sealed_key").WithDetails("parameter", "sealed_key"))
		return
	}

	op, err := h.d.Ops.Start(r.Context(), id, apitypes.OpBackupVerify, "fetch_manifest", "verify")
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	go h.runVerifyOp(context.WithoutCancel(r.Context()), op, id, req, dk)
	writeOperation(w, r, op)
}

func (h *handlers) runVerifyOp(bctx context.Context, op apitypes.Operation, id string, req apitypes.VerifyBackupRequest, dk archive.DataKey) {
	res, verr := h.d.Verifier.Verify(bctx, backup.VerifyRequest{
		Target:       req.Target,
		DeploymentID: id,
		BackupID:     req.BackupID,
		DataKey:      dk,
	})
	if verr != nil {
		_ = h.d.Ops.Fail(bctx, op.ID, verr)
		return
	}
	_ = h.d.Ops.Step(bctx, op.ID, "verify", "completed", "")
	_ = h.d.Ops.Succeed(bctx, op.ID, map[string]any{
		"ok":    res.OK,
		"parts": res.Parts,
		"bytes": res.Bytes,
	})
}

// openRestoreKey unseals a restore/verify sealed data key (AAD
// <deployment_id>|restore_key, plaintext {"kid":...,"data_key":b64-32}).
func openRestoreKey(open func(sv apitypes.SealedValue, aad []byte) ([]byte, error), sv apitypes.SealedValue, depID string) (archive.DataKey, error) {
	if open == nil {
		return archive.DataKey{}, apierr.NewCode(apierr.NotReady, "no unsealer configured")
	}
	raw, err := open(sv, seal.AADRestoreKey(depID))
	if err != nil {
		return archive.DataKey{}, err
	}
	var k struct {
		DataKey string `json:"data_key"`
	}
	if err := json.Unmarshal(raw, &k); err != nil {
		return archive.DataKey{}, err
	}
	b, err := base64.RawStdEncoding.DecodeString(k.DataKey)
	if err != nil || len(b) != 32 {
		return archive.DataKey{}, errors.New("invalid restore data key plaintext")
	}
	var dk archive.DataKey
	copy(dk[:], b)
	return dk, nil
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
		pub := decodeRecipientPub(rr.Pub)
		out = append(out, archive.Recipient{KeyID: rr.KID, Pub: pub})
	}
	return out
}

// decodeRecipientPub decodes the base64 recipient public key
// (API-CONTRACT: "list of base64 strings" for backup recipients).
// A zero pub is deliberately kept: HPKE wrap then fails loudly instead
// of silently producing an undecryptable manifest.
func decodeRecipientPub(s string) (pub [32]byte) {
	b, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil || len(b) != len(pub) {
		return pub
	}
	copy(pub[:], b)
	return pub
}
