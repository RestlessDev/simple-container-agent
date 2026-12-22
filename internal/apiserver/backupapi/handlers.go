// SPDX-License-Identifier: Apache-2.0

package backupapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/backup"
	"github.com/RestlessDev/simple-container-agent/internal/backup/archive"
	"github.com/RestlessDev/simple-container-agent/internal/backup/s3"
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
	// Deleter removes a backup's objects from its target (guide §16.5).
	Deleter BackupDeleter
	Open    func(sv apitypes.SealedValue, aad []byte) ([]byte, error)
	Log     *slog.Logger
	// AllowInsecure relaxes the https-only S3 endpoint rule for backup
	// discovery (test mirrors / MinIO in development), mirroring the
	// orchestrator's and restorer's knob.
	AllowInsecure bool
}

// BackupRunner performs a backup (the orchestrator in production).
type BackupRunner interface {
	RunToBackup(ctx context.Context, req backup.BackupRequest) (*backup.BackupResult, error)
}

// BackupDeleter deletes one backup's objects, manifest first.
type BackupDeleter interface {
	DeleteBackup(ctx context.Context, targetName, depID, backupID string) (*backup.DeleteResult, error)
}

// busyReporter is implemented by a BackupRunner that can tell whether a
// backup is already running (one at a time per agent, guide §16.3).
type busyReporter interface{ Busy() bool }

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
	Credentials(ctx context.Context, name string) (backup.Credentials, error)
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
	if b, ok := h.d.Backup.(busyReporter); ok && b.Busy() {
		apiserver.WriteError(w, r, errBackupInProgress())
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
		if errors.Is(rerr, backup.ErrBusy) {
			rerr = errBackupInProgress()
		}
		_ = h.d.Ops.Fail(bctx, op.ID, rerr)
		return
	}
	_ = h.d.Ops.Step(bctx, op.ID, "manifest", apitypes.OpSucceeded, "")
	result := map[string]any{
		"backup_id":  res.BackupID,
		"target":     res.Target,
		"bytes":      res.Bytes,
		"volumes":    res.Volumes,
		"duration_s": res.DurationS,
		"restarted":  res.Restarted,
	}
	if len(res.HookWarnings) > 0 {
		result["hook_warnings"] = res.HookWarnings
	}
	_ = h.d.Ops.Succeed(bctx, op.ID, result)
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
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidSealedValue,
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
	_ = h.d.Ops.Step(bctx, op.ID, "verify", apitypes.OpSucceeded, "")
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
	b, err := decodeBase64(k.DataKey)
	if err != nil || len(b) != 32 {
		return archive.DataKey{}, errors.New("invalid restore data key plaintext")
	}
	var dk archive.DataKey
	copy(dk[:], b)
	return dk, nil
}

// list handles GET /v1/deployments/{id}/backups (guide §16.5): the
// deployment's backups on one target (?target=) or, without it, on every
// configured target, found under <target prefix>/<deployment_id>/.
func (h *handlers) list(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	var targets []backup.Target
	if name := r.URL.Query().Get("target"); name != "" {
		t, err := h.d.Targets.Get(r.Context(), name)
		if err != nil {
			apiserver.WriteError(w, r, targetErr(err))
			return
		}
		targets = []backup.Target{t}
	} else {
		all, err := h.d.Targets.All(r.Context())
		if err != nil {
			apiserver.WriteError(w, r, err)
			return
		}
		targets = all
	}
	items := []apitypes.BackupInfo{}
	for _, t := range targets {
		found, err := h.scanTarget(r.Context(), t, joinKey(t.Prefix, id)+"/", id)
		if err != nil {
			apiserver.WriteError(w, r, err)
			return
		}
		items = append(items, found...)
	}
	sortBackups(items)
	apiserver.WriteJSON(w, http.StatusOK, apitypes.List[apitypes.BackupInfo]{Items: items})
}

// discover handles GET /v1/backups?target=...&prefix=... (guide §16.5):
// list/discover backups directly in a target bucket — how a CP finds
// backups to restore on a different host. prefix is an object-key prefix
// (e.g. "prod/app-7f3a9c/"); it defaults to the target's own prefix.
// Every manifest.json under it is reported, whatever the key depth.
func (h *handlers) discover(w http.ResponseWriter, r *http.Request) {
	targetName := r.URL.Query().Get("target")
	if targetName == "" {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest,
			"target query parameter is required").WithDetails("parameter", "target"))
		return
	}
	t, err := h.d.Targets.Get(r.Context(), targetName)
	if err != nil {
		apiserver.WriteError(w, r, targetErr(err))
		return
	}
	prefix := r.URL.Query().Get("prefix")
	if prefix == "" {
		prefix = t.Prefix
	}
	items, err := h.scanTarget(r.Context(), t, prefix, "")
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	if items == nil {
		items = []apitypes.BackupInfo{}
	}
	sortBackups(items)
	apiserver.WriteJSON(w, http.StatusOK, apitypes.List[apitypes.BackupInfo]{Items: items})
}

// scanTarget lists the target under prefix and summarizes every backup
// manifest found. depID, when non-empty, keeps only that deployment's
// backups. Unreadable or foreign manifest.json objects are skipped.
func (h *handlers) scanTarget(ctx context.Context, t backup.Target, prefix, depID string) ([]apitypes.BackupInfo, error) {
	creds, err := h.d.Targets.Credentials(ctx, t.Name)
	if err != nil {
		return nil, err
	}
	client, err := s3.New(s3.Options{
		Endpoint:  t.Endpoint,
		Region:    t.Region,
		Bucket:    t.Bucket,
		PathStyle: t.PathStyle,
		AccessKey: creds.AccessKeyID,
		SecretKey: &creds.SecretAccessKey,
		Insecure:  h.d.AllowInsecure,
	})
	if err != nil {
		return nil, err
	}
	objs, err := client.ListObjects(ctx, prefix)
	if err != nil {
		return nil, err
	}
	var items []apitypes.BackupInfo
	for _, o := range objs {
		if o.Key != "manifest.json" && !strings.HasSuffix(o.Key, "/manifest.json") {
			continue
		}
		raw, err := client.GetObjectBytes(ctx, o.Key)
		if err != nil {
			continue
		}
		var m apitypes.Manifest
		if err := json.Unmarshal(raw, &m); err != nil || m.BackupID == "" || m.DeploymentID == "" {
			continue
		}
		if depID != "" && m.DeploymentID != depID {
			continue
		}
		var n int64
		for _, p := range m.Parts {
			n += p.Size
		}
		items = append(items, apitypes.BackupInfo{
			DeploymentID: m.DeploymentID,
			BackupID:     m.BackupID,
			CreatedAt:    m.CreatedAt,
			Bytes:        n,
			Target:       t.Name,
		})
	}
	return items, nil
}

// joinKey joins object-key segments with single slashes.
func joinKey(prefix, seg string) string {
	prefix = strings.TrimSuffix(prefix, "/")
	if prefix == "" {
		return seg
	}
	return prefix + "/" + seg
}

// sortBackups orders newest first, then by deployment and backup id.
func sortBackups(items []apitypes.BackupInfo) {
	sort.Slice(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if !a.CreatedAt.Equal(b.CreatedAt) {
			return a.CreatedAt.After(b.CreatedAt)
		}
		if a.DeploymentID != b.DeploymentID {
			return a.DeploymentID < b.DeploymentID
		}
		return a.BackupID < b.BackupID
	})
}

// delete handles DELETE /v1/deployments/{id}/backups/{backup_id}
// (guide §16.5). Implemented by task 45/46; until then 503.
// delete handles DELETE /v1/deployments/{id}/backups/{backup_id}?target=
// (deployment-scoped form of guide §16.5's delete).
func (h *handlers) delete(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	h.startDelete(w, r, id)
}

// deleteByQuery handles DELETE /v1/backups/{backup_id}?target=&deployment_id=
// (guide §16.5).
func (h *handlers) deleteByQuery(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("deployment_id")
	if !apitypes.IDPattern.MatchString(id) {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest,
			"deployment_id query parameter is required").WithDetails("parameter", "deployment_id"))
		return
	}
	h.startDelete(w, r, id)
}

// startDelete validates a backup deletion and runs it as a backup.delete
// operation: 202 + operation; the result is {backup_id, deployment_id,
// target, objects, bytes}. The manifest goes first, so the backup
// disappears atomically.
func (h *handlers) startDelete(w http.ResponseWriter, r *http.Request, depID string) {
	backupID := r.PathValue("backup_id")
	if !apitypes.IsBackupID(backupID) {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest,
			"invalid backup_id").WithDetails("parameter", "backup_id"))
		return
	}
	targetName := r.URL.Query().Get("target")
	if targetName == "" {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest,
			"target query parameter is required").WithDetails("parameter", "target"))
		return
	}
	if h.d.Deleter == nil {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.NotReady,
			"backup deletion is not available"))
		return
	}
	if _, err := h.d.Targets.Get(r.Context(), targetName); err != nil {
		apiserver.WriteError(w, r, targetErr(err))
		return
	}
	op, err := h.d.Ops.Start(r.Context(), depID, apitypes.OpBackupDelete, "delete")
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	go func(bctx context.Context) {
		res, derr := h.d.Deleter.DeleteBackup(bctx, targetName, depID, backupID)
		if derr != nil {
			if h.d.Log != nil {
				h.d.Log.Error("backup delete failed", "op", op.ID, "deployment", depID, "backup", backupID, "err", derr)
			}
			_ = h.d.Ops.Fail(bctx, op.ID, derr)
			return
		}
		_ = h.d.Ops.Step(bctx, op.ID, "delete", apitypes.OpSucceeded, "")
		_ = h.d.Ops.Succeed(bctx, op.ID, res)
	}(context.WithoutCancel(r.Context()))
	writeOperation(w, r, op)
}

func errBackupInProgress() error {
	return apierr.NewCode(apierr.BackupInProgress, "a backup is already running on this agent")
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
	b, err := decodeBase64(s)
	if err != nil || len(b) != len(pub) {
		return pub
	}
	copy(pub[:], b)
	return pub
}

// decodeBase64 accepts the base64 forms a CP may reasonably send for a
// key ("base64" in the guide): standard or URL alphabet, padded or not.
func decodeBase64(s string) ([]byte, error) {
	var lastErr error
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		b, err := enc.DecodeString(s)
		if err == nil {
			return b, nil
		}
		lastErr = err
	}
	return nil, lastErr
}
