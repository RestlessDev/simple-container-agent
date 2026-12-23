// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver/backupapi"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver/deployments"
	"github.com/RestlessDev/simple-container-agent/internal/backup"
	"github.com/RestlessDev/simple-container-agent/internal/backup/archive"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/seal"
	"github.com/RestlessDev/simple-container-agent/internal/engine"
	"github.com/RestlessDev/simple-container-agent/internal/events"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/version"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Backup production wiring (tasks 44/45): the backup orchestrator, the
// restore engine adapter Skillsand the shared target store, assembled in
// newBackupAPI and registered in registerRoutes. Config knobs
// (recovery_public_key, bandwidth, staging dir, allow_insecure) default
// to the safe values until a backup config section lands.

const (
	backupTargetsIndexKey = "backup/targets"
	backupTargetKeyPrefix = "backup/targets/"
	backupLastBackupKey   = "backup/last_backup/"
)

// backupTargets implements backupapi.TargetStore and backup.Store over
// the state KV: the target description plus the caller-supplied sealed
// credentials. Credentials are unsealed at use time with AAD
// agent|backup_target|<name> (guide §16.4).
type backupTargets struct {
	st   *state.Store
	open func(ctx context.Context, sv apitypes.SealedValue, aad []byte) ([]byte, error)
}

// backupTargetRow is the stored form of one target.
type backupTargetRow struct {
	Target backup.Target        `json:"target"`
	Sealed apitypes.SealedValue `json:"sealed,omitempty"`
}

// Get returns one target by name (backup.Store/backupapi.TargetStore).
func (s *backupTargets) Get(ctx context.Context, name string) (backup.Target, error) {
	raw, err := s.st.KVGet(ctx, backupTargetKeyPrefix+name)
	if errors.Is(err, state.ErrNotFound) {
		return backup.Target{}, fmt.Errorf("backup target %q not found", name)
	}
	if err != nil {
		return backup.Target{}, err
	}
	var row backupTargetRow
	if err := json.Unmarshal(raw, &row); err != nil {
		return backup.Target{}, fmt.Errorf("backup target %q: %w", name, err)
	}
	return row.Target, nil
}

// All returns every configured target, in name order.
func (s *backupTargets) All(ctx context.Context) ([]backup.Target, error) {
	raw, err := s.st.KVGet(ctx, backupTargetsIndexKey)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	var names []string
	if err := json.Unmarshal(raw, &names); err != nil {
		return nil, err
	}
	out := make([]backup.Target, 0, len(names))
	for _, name := range names {
		t, err := s.Get(ctx, name)
		if err != nil {
			continue // dropped alongside a failed PUT
		}
		out = append(out, t)
	}
	return out, nil
}

// Put stores a target and its sealed credentials, replacing any
// previous value under the name.
func (s *backupTargets) Put(ctx context.Context, name string, t backup.Target, sealed apitypes.SealedValue) error {
	row, err := json.Marshal(backupTargetRow{Target: t, Sealed: sealed})
	if err != nil {
		return err
	}
	if err := s.st.KVPut(ctx, backupTargetKeyPrefix+name, row); err != nil {
		return err
	}
	var names []string
	if raw, err := s.st.KVGet(ctx, backupTargetsIndexKey); err == nil {
		_ = json.Unmarshal(raw, &names)
	}
	found := false
	for _, n := range names {
		if n == name {
			found = true
			break
		}
	}
	if !found {
		names = append(names, name)
	}
	idx, err := json.Marshal(names)
	if err != nil {
		return err
	}
	return s.st.KVPut(ctx, backupTargetsIndexKey, idx)
}

// Credentials unseals the target's stored credentials at use time
// (rotation-safe), with no stored credentials answering zero values
// that fail at the S3 layer with a clear error.
func (s *backupTargets) Credentials(ctx context.Context, name string) (backup.Credentials, error) {
	raw, err := s.st.KVGet(ctx, backupTargetKeyPrefix+name)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return backup.Credentials{}, fmt.Errorf("backup target %q not found", name)
		}
		return backup.Credentials{}, err
	}
	var row backupTargetRow
	if err := json.Unmarshal(raw, &row); err != nil {
		return backup.Credentials{}, err
	}
	if row.Sealed.V == 0 {
		return backup.Credentials{}, nil
	}
	plain, err := s.open(ctx, row.Sealed, seal.AADBackupTarget(name))
	if err != nil {
		return backup.Credentials{}, fmt.Errorf("backup target %q: credentials: %w", name, err)
	}
	var creds backup.Credentials
	if err := json.Unmarshal(plain, &creds); err != nil {
		clear(plain)
		return backup.Credentials{}, err
	}
	clear(plain)
	return creds, nil
}

// backupDeploymentState is the backupapi DeploymentState over the state
// store; last_backup_at lives in the KV because the deployments table
// carries no such column.
type backupDeploymentState struct{ st *state.Store }

// GetDeployment passthrough.
func (s backupDeploymentState) GetDeployment(ctx context.Context, id string) (state.Deployment, error) {
	return s.st.GetDeployment(ctx, id)
}

// SetLastBackupAt records the timestamp under a KV key.
func (s backupDeploymentState) SetLastBackupAt(ctx context.Context, depID string, at time.Time) error {
	raw, err := at.UTC().MarshalText()
	if err != nil {
		return err
	}
	return s.st.KVPut(ctx, backupLastBackupKey+depID, raw)
}

// backupEngineOps adapts the engine's async lifecycle ops to the
// orchestrator's synchronous DeploymentOps.
type backupEngineOps struct {
	st  *state.Store
	e   *engine.Engine
	ops *ops.Service
	clk sys.Clock
	log *slog.Logger
}

// StopWholeStack stops the whole stack and blocks until the operation
// finishes serious (a backup must not race a running stack). A
// not-running deployment reports wasRunning=false without erroring.
func (o backupEngineOps) StopWholeStack(ctx context.Context, depID string) (bool, error) {
	dep, err := o.st.GetDeployment(ctx, depID)
	if err != nil {
		return false, err
	}
	wasRunning := dep.State == apitypes.StateRunning
	if !wasRunning {
		return false, nil
	}
	op, err := o.e.Stop(engine.MarkBackupInternal(ctx), depID, "", 0)
	if err != nil {
		return false, err
	}
	if err := waitOp(ctx, o.ops, op.ID); err != nil {
		return false, err
	}
	return true, nil
}

// StartWholeStack starts the whole stack and blocks until the
// operation finishes. An already-running deployment is a fast success.
func (o backupEngineOps) StartWholeStack(ctx context.Context, depID string) error {
	dep, err := o.st.GetDeployment(ctx, depID)
	if err != nil {
		return err
	}
	if dep.State == apitypes.StateRunning {
		return nil
	}
	op, err := o.e.Start(engine.MarkBackupInternal(ctx), depID, "")
	if err != nil {
		return err
	}
	return waitOp(ctx, o.ops, op.ID)
}

// waitOp blocks until the operation finishes, for at most ten minutes.
func waitOp(ctx context.Context, svc *ops.Service, opID string) error {
	deadline := time.Now().Add(10 * time.Minute)
	for {
		op, done, err := svc.Wait(ctx, opID, 15*time.Second)
		if err != nil {
			return err
		}
		if done {
			if op.State == apitypes.OpFailed {
				return fmt.Errorf("operation %s failed: %s", opID, op.Error)
			}
			return nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return fmt.Errorf("operation %s did not finish", opID)
		}
	}
}

// VolumeReaders streams every managed volume of the deployment as a
// tar.zst stream, keyed by base name (guide §16.2). Ownership is
// normalized to container-relative uids (host_uid - host_base) so a
// restore on any host shifts the files into the new deployment's
// idmap slot (A1, task 45): a deployment without a userns map keeps
// absolute uids.
func (o backupEngineOps) VolumeReaders(ctx context.Context, depID string) ([]backup.VolumeReader, error) {
	vols, err := o.e.VolumeMounts(ctx, depID)
	if err != nil {
		return nil, err
	}
	offset := 0
	if dep, err := o.st.GetDeployment(ctx, depID); err == nil {
		offset = engine.HostBaseForIndex(dep.IDMapIndex)
	}
	out := make([]backup.VolumeReader, 0, len(vols))
	for base, mnt := range vols {
		dir := mnt
		out = append(out, backup.VolumeReader{
			Name:        base,
			StagingSize: dirSizeBytes(dir),
			Open: func(ctx context.Context) (io.ReadCloser, error) {
				pr, pw := io.Pipe()
				go func() {
					err := archive.TarVolume(ctx, dir, pw, archive.TarOptions{UIDOffset: -offset, GIDOffset: -offset})
					_ = pw.CloseWithError(err)
				}()
				return pr, nil
			},
		})
	}
	return out, nil
}

// dirSizeBytes is the total size of a directory tree (staging
// preflight), best effort.
func dirSizeBytes(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if info, err := d.Info(); err == nil {
				total += info.Size()
			}
		}
		return nil
	})
	return total
}

// cryptoRand is the CSPRNG backing backup data keys.
func cryptoRand() io.Reader { return cryptorand.Reader }

// backupConfig carries the knobs the backup wiring uses until a backup
// config section exists; all defaults are the safe ones.
type backupConfig struct {
	allowInsecure  bool
	bandwidthLimit int64
	stagingDir     string
}

// backupWiring is what registerBackup hands back: the restore handler
// for the deployments create route and the backup scheduler loop.
type backupWiring struct {
	restore  deployments.RestoreHandler
	schedule *backup.Schedule
}

// newBackupTargets is the target store over the state KV.
func openBackupTargets(st *state.Store, encPriv []byte) *backupTargets {
	return &backupTargets{st: st, open: func(ctx context.Context, sv apitypes.SealedValue, aad []byte) ([]byte, error) {
		return seal.Open(encPriv, sv, aad)
	}}
}

// registerBackup assembles the production backup API surface (orchestrator,
// restorer, target store, scheduler) and returns the restore handler for
// the deployments create route and the scheduler.
func registerBackup(s *apiserver.Server, d registerDeps, b backupConfig) backupWiring {
	targets := openBackupTargets(d.st, d.ident.EncPriv)
	restorer := backup.NewRestorer(engine.NewRestoreEngine(d.eng))
	restorer.Store = targets
	restorer.ResolveCredentials = targets.Credentials
	restorer.AllowInsecureEndpoint = b.allowInsecure
	restorer.BandwidthLimit = b.bandwidthLimit

	var recovery *[32]byte
	if k := d.cfg.Backup.RecoveryPublicKey; k != "" {
		if raw, err := base64.StdEncoding.DecodeString(k); err == nil && len(raw) == 32 {
			recovery = new([32]byte)
			copy(recovery[:], raw)
		}
	}
	orchestrator := &backup.Orchestrator{
		RecoveryPubKey:     recovery,
		StagingDir:         d.cfg.Backup.StagingDir,
		BandwidthLimit:     int64(d.cfg.Backup.BandwidthLimit),
		Targets:            targets,
		Deployment:         backupEngineOps{st: d.st, e: d.eng, ops: d.ops, clk: d.clk, log: d.log},
		DataKeyRand:        cryptoRand(),
		Spec:               d.eng.BackupSpec,
		Secret:             d.eng.BackupSecrets,
		Hooks:              d.eng,
		AgentID:            agentIDOf(d),
		AgentVersion:       version.Short(),
		Logger:             d.log,
		ResolveCredentials: targets.Credentials,
		// The backup upload path refuses plain-HTTP S3 endpoints unless
		// allowed (test mirrors / MinIO in development); mirror the
		// restorer's knob (task 47a scenario 12).
		AllowInsecure: b.allowInsecure,
		ExitEventFn:   backupEventPublisher(d),
	}
	depState := backupDeploymentState{d.st}

	h := backupapi.Register(s, backupapi.Deps{
		Backup:   orchestrator,
		Ops:      d.ops,
		State:    depState,
		Targets:  targets,
		Verifier: restorer,
		Restorer: restorer,
		Deleter:  restorer,
		Log:      d.log,
		// Discovery lists the target bucket directly (guide §16.5);
		// mirror the orchestrator's insecure-endpoint knob.
		AllowInsecure: b.allowInsecure,
		Open: func(sv apitypes.SealedValue, aad []byte) ([]byte, error) {
			return seal.Open(d.ident.EncPriv, sv, aad)
		},
	})
	return backupWiring{
		restore:  h,
		schedule: newBackupSchedule(d, orchestrator, restorer, depState),
	}
}

// backupEventPublisher emits backup.completed / backup.failed (guide
// §15.3) for every backup, API-requested or scheduled.
func backupEventPublisher(d registerDeps) func(ctx context.Context, depID string, failed bool, res *backup.BackupResult) {
	if d.bus == nil {
		return nil
	}
	return func(ctx context.Context, depID string, failed bool, res *backup.BackupResult) {
		typ := apitypes.EventBackupCompleted
		data := map[string]any{}
		if res != nil {
			data["backup_id"] = res.BackupID
			data["target"] = res.Target
		}
		if failed {
			typ = apitypes.EventBackupFailed
		} else if res != nil {
			data["bytes"] = res.Bytes
			data["volumes"] = res.Volumes
			data["duration_s"] = res.DurationS
			data["restarted"] = res.Restarted
			if len(res.HookWarnings) > 0 {
				data["hook_warnings"] = res.HookWarnings
			}
		}
		raw, err := json.Marshal(data)
		if err != nil {
			return
		}
		d.bus.Publish(events.Event{Type: typ, DeploymentID: depID, Data: raw})
	}
}

// newBackupSchedule wires the per-deployment backup schedule (guide
// §16.4): deployments whose spec has backup.schedule are backed up on
// their 5-field UTC cron, then pruned to backup.retain backups on the
// target (never the last one).
func newBackupSchedule(d registerDeps, o *backup.Orchestrator, r *backup.Restorer, ds backupDeploymentState) *backup.Schedule {
	settings := func(ctx context.Context, depID string) (*apitypes.BackupSettings, error) {
		dep, err := d.st.GetDeployment(ctx, depID)
		if err != nil {
			return nil, err
		}
		var spec apitypes.DeploymentRequest
		if err := json.Unmarshal(dep.SpecJSON, &spec); err != nil {
			return nil, err
		}
		return spec.Backup, nil
	}
	return &backup.Schedule{
		Logger: d.log,
		Now:    func() time.Time { return d.clk.Now().UTC() },
		Provider: func(ctx context.Context) ([]backup.ScheduledDeployment, error) {
			deps, err := d.st.ListDeployments(ctx, state.DeploymentFilter{})
			if err != nil {
				return nil, err
			}
			var out []backup.ScheduledDeployment
			for _, dep := range deps {
				var spec apitypes.DeploymentRequest
				if json.Unmarshal(dep.SpecJSON, &spec) != nil || spec.Backup == nil ||
					spec.Backup.Schedule == "" || spec.Backup.Target == "" {
					continue
				}
				sd := backup.ScheduledDeployment{
					DeploymentID: dep.ID, Target: spec.Backup.Target, Schedule: spec.Backup.Schedule,
					Retain: spec.Backup.Retain, Consistency: spec.Backup.Consistency,
				}
				if raw, err := d.st.KVGet(ctx, backupLastBackupKey+dep.ID); err == nil {
					_ = sd.LastBackupAt.UnmarshalText(raw)
				}
				out = append(out, sd)
			}
			return out, nil
		},
		RunOne: func(ctx context.Context, depID string) (string, error) {
			bs, err := settings(ctx, depID)
			if err != nil || bs == nil {
				return "", fmt.Errorf("backup schedule: %s: no backup settings (%v)", depID, err)
			}
			res, err := o.RunToBackup(ctx, backup.BackupRequest{
				DeploymentID: depID, Target: bs.Target, Consistency: bs.Consistency,
			})
			if err != nil {
				return "", err
			}
			if bs.Retain > 0 {
				ret := &backup.Retention{
					List: func(ctx context.Context, dep string) ([]backup.BackupInfo, error) {
						return r.ListBackups(ctx, bs.Target, dep)
					},
					Delete: func(ctx context.Context, dep, id string) error {
						_, err := r.DeleteBackup(ctx, bs.Target, dep, id)
						return err
					},
					Now: d.clk.Now,
				}
				if n, err := ret.Prune(ctx, depID, backup.RetainParams{Keep: bs.Retain}); err != nil {
					d.log.Warn("backup retention failed", "deployment", depID, "err", err)
				} else if n > 0 {
					d.log.Info("backup retention pruned backups", "deployment", depID, "deleted", n)
				}
			}
			return res.BackupID, nil
		},
		UpdateLastBackupAt: ds.SetLastBackupAt,
	}
}

// agentIDOf resolves the registered agent id ("unset" before
// registration), used to name the agent in backup manifests.
func agentIDOf(d registerDeps) string {
	rec, ok, err := d.reg.Get(context.Background())
	if err != nil || !ok {
		return "unset"
	}
	return rec.AgentID
}
