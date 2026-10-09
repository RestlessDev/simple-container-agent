// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/backup/archive"
	"github.com/RestlessDev/simple-container-agent/internal/backup/s3"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// VerifyResult is the verify operation result (guide §16.6): downloads a
// backup end to end and validates every part, reporting the part/byte
// accounting.
type VerifyResult struct {
	OK    bool  `json:"ok"`
	Parts int   `json:"parts"`
	Bytes int64 `json:"bytes"`
}

// VerifyRequest describes a verify (guide §16.6): which target,
// deployment and backup to validate, plus the already-unsealed data key
// (the caller opens sealed_key before calling).
type VerifyRequest struct {
	Target       string
	DeploymentID string
	BackupID     string
	DataKey      archive.DataKey
}

// RestoreRequest describes a restore (guide §16.6): the new deployment id
// to create, the source deployment id whose backup's objects are read,
// the target's name and backup id, plus the already-unsealed data key and
// whether to start the result.
type RestoreRequest struct {
	DeploymentID       string // new (target) deployment id
	SourceDeploymentID string // where the backup objects live
	Target             string
	BackupID           string
	DataKey            archive.DataKey
	Start              bool
}

// RestoreEngine is the deployment-side surface the restore pipeline
// drives. It owns skeleton creation (empty volumes with their quotas and
// a fresh id-map index), the volume-data swap-in, image pull, stack
// creation, overrides, start and post-deploy. The production
// implementation is wired in task 45/46; tests use a fake.
type RestoreEngine interface {
	// CreateSkeleton creates the deployment with start=false and returns
	// the id-map UID/GID base and volume mountpoints keyed by volume base
	// name. Volumes exist (with their quotas) but are empty.
	CreateSkeleton(ctx context.Context, req apitypes.DeploymentRequest) (idMapBase int, mounts map[string]string, err error)

	// SwapInVolumes atomically replaces each skeleton volume's contents
	// with the staged extracted tree at the given paths.
	SwapInVolumes(ctx context.Context, depID string, staged map[string]string) error

	// BuildStack pulls images, creates the stack with the allocated ports,
	// applies overrides and starts it when start=true, running post_deploy
	// per its run policy. A failure leaves nothing behind.
	BuildStack(ctx context.Context, depID string, start bool, overrides *apitypes.RestoreOverrides) (*apitypes.Deployment, error)

	// ResealSecrets re-encrypts the restored secrets with this agent's
	// at-rest box for the given deployment, so the restored deployment
	// holds working secret values.
	ResealSecrets(ctx context.Context, depID string, secrets []byte) error

	// DeleteSkeleton tears down everything the restore created, for the
	// failed-restore path (guide §16.6 "leaves nothing behind").
	DeleteSkeleton(ctx context.Context, depID string) error

	// Lock holds the engine's per-deployment lock for the whole restore
	// and returns its release. While held, the reconciler leaves the
	// half-built deployment alone (it would otherwise stop the freshly
	// started containers of a skeleton whose desired state is still
	// "stopped", or recreate services mid-build).
	Lock(depID string) (unlock func())
}

// Restorer runs the restore and verify pipelines (guide §16.5/16.6). It
// is HTTP-free; the backupapi package wires it to the engine, the target
// store and the operation recorder.
// Restorer restores deployments from backups (guide §16.6) and verifies
// them end to end (guide §16.6/§16.7). Production instances are built
// with NewRestorer; tests build them in-package.
type Restorer struct {
	Store                 Store
	AllowInsecureEndpoint bool
	BandwidthLimit        int64
	ResolveCredentials    func(ctx context.Context, targetName string) (Credentials, error)
	Logger                *slog.Logger

	engine RestoreEngine
	// newClient is an override hook for tests; nil builds a real client.
	newClient func(ctx context.Context, t Target) (*s3.Client, error)
}

// NewRestorer returns a Restorer wired to the engine's restore adapter
// (the production RestoreEngine implementation of this package's
// RestoreEngine interface, task 45).
func NewRestorer(engine RestoreEngine) *Restorer {
	return &Restorer{engine: engine}
}

func (r *Restorer) logger() *slog.Logger {
	if r.Logger != nil {
		return r.Logger
	}
	return slog.New(slog.DiscardHandler)
}

// Verify downloads and validates a backup end to end without restoring
// (guide §16.6). Every part is streamed through its sha256 and the
// manifest MAC is checked.
func (r *Restorer) Verify(ctx context.Context, req VerifyRequest) (*VerifyResult, error) {
	res, err := r.verify(ctx, req)
	return res, classifyIntegrity(err)
}

func (r *Restorer) verify(ctx context.Context, req VerifyRequest) (*VerifyResult, error) {
	client, base, err := r.prepare(ctx, req.Target, req.DeploymentID, req.BackupID)
	if err != nil {
		return nil, err
	}
	v, err := r.loadManifest(ctx, client, base, req.DataKey)
	if err != nil {
		return nil, err
	}
	if err := archive.VerifyParts(&v.m, func(name string) (io.ReadCloser, error) {
		return r.openObject(ctx, client, base, name)
	}); err != nil {
		return nil, err
	}
	var total int64
	for _, p := range v.m.Parts {
		total += p.Size
	}
	return &VerifyResult{OK: true, Parts: len(v.m.Parts), Bytes: total}, nil
}

// Restore restores a deployment from a backup (guide §16.6). The data
// key has already been unsealed by the caller (backupapi opens sealed_key
// with AAD <new_deployment_id>|restore_key). req carries the target
// deployment id, the source backup and the start flag. The spec, secrets
// and volume data come from the backup; only hostnames, resources and env
// may be overridden.
func (r *Restorer) Restore(ctx context.Context, req RestoreRequest, overrides *apitypes.RestoreOverrides) (*apitypes.Deployment, error) {
	dep, err := r.restore(ctx, req, overrides)
	return dep, classifyIntegrity(err)
}

func (r *Restorer) restore(ctx context.Context, req RestoreRequest, overrides *apitypes.RestoreOverrides) (*apitypes.Deployment, error) {
	if r.engine == nil {
		return nil, errors.New("restore: no restore engine")
	}
	unlock := r.engine.Lock(req.DeploymentID)
	defer unlock()
	client, base, err := r.prepare(ctx, req.Target, req.SourceDeploymentID, req.BackupID)
	if err != nil {
		return nil, err
	}
	v, err := r.loadManifest(ctx, client, base, req.DataKey)
	if err != nil {
		return nil, err
	}

	// The key handshake bound the data key to this deployment id; the
	// backup's own deployment id is only informational for migration.
	spec, err := r.decryptStream(ctx, client, base, v, "spec", "spec.json.enc")
	if err != nil {
		return nil, fmt.Errorf("restore: spec: %w", err)
	}
	secrets, err := r.decryptStream(ctx, client, base, v, "secrets", "secrets.json.enc")
	if err != nil {
		return nil, fmt.Errorf("restore: secrets: %w", err)
	}
	createReq, err := r.buildCreateReq(req, overrides, spec)
	if err != nil {
		return nil, err
	}

	// Validate every part in the store before touching the disk.
	if err := archive.VerifyParts(&v.m, func(name string) (io.ReadCloser, error) {
		return r.openObject(ctx, client, base, name)
	}); err != nil {
		return nil, fmt.Errorf("restore: verify parts: %w", err)
	}

	idMapBase, mounts, err := r.engine.CreateSkeleton(ctx, createReq)
	if err != nil {
		return nil, err
	}
	if err := r.stageVolumes(ctx, client, base, v, req.DeploymentID, mounts, idMapBase); err != nil {
		_ = r.engine.DeleteSkeleton(ctx, req.DeploymentID)
		return nil, err
	}
	if err := r.engine.ResealSecrets(ctx, req.DeploymentID, secrets); err != nil {
		_ = r.engine.DeleteSkeleton(ctx, req.DeploymentID)
		return nil, err
	}

	dep, err := r.engine.BuildStack(ctx, req.DeploymentID, req.Start, overrides)
	if err != nil {
		_ = r.engine.DeleteSkeleton(ctx, req.DeploymentID)
		return nil, err
	}
	return dep, nil
}

// prepare resolves the target, builds an S3 client and returns the
// backup's object prefix.
func (r *Restorer) prepare(ctx context.Context, targetName, depID, backupID string) (*s3.Client, string, error) {
	t, err := r.Store.Get(ctx, targetName)
	if err != nil {
		return nil, "", err
	}
	client, err := r.buildClient(ctx, t)
	if err != nil {
		return nil, "", err
	}
	return client, objBase(t, depID, backupID), nil
}

// buildClient returns an S3 client for the target, resolving credentials
// at use time (rotation-safe), mirroring the orchestrator.
func (r *Restorer) buildClient(ctx context.Context, t Target) (*s3.Client, error) {
	if r.newClient != nil {
		return r.newClient(ctx, t)
	}
	if r.ResolveCredentials == nil {
		return nil, errors.New("restore: ResolveCredentials not set")
	}
	res, err := r.ResolveCredentials(ctx, t.Name)
	if err != nil {
		return nil, err
	}
	return s3.New(s3.Options{
		Endpoint:                t.Endpoint,
		Region:                  t.Region,
		Bucket:                  t.Bucket,
		PathStyle:               t.PathStyle,
		AccessKey:               res.AccessKeyID,
		SecretKey:               &res.SecretAccessKey,
		Insecure:                r.AllowInsecureEndpoint,
		BandwidthLimitBytesPerS: r.BandwidthLimit,
	})
}

// objBase is the object prefix under which a backup's objects live.
func objBase(t Target, depID, backupID string) string {
	return depPrefix(t, depID) + backupID
}

// depPrefix is the key prefix of one deployment's backups on a target:
// <prefix>/<deployment_id>/ (guide §16.2), or <deployment_id>/ when the
// target has no prefix.
func depPrefix(t Target, depID string) string {
	p := strings.Trim(t.Prefix, "/")
	if p == "" {
		return depID + "/"
	}
	return p + "/" + depID + "/"
}

// openObject returns a streaming reader for one part object under base.
// Part names in the manifest may contain "/" (volumes/<name>...); the
// object key is the guide §16.2 layout, see objectKey.
func (r *Restorer) openObject(ctx context.Context, client *s3.Client, base, name string) (io.ReadCloser, error) {
	pr, pw := io.Pipe()
	go func() {
		defer pw.Close()
		if err := client.GetObject(ctx, objectKey(base, name), pw, ""); err != nil {
			_ = pw.CloseWithError(err)
		}
	}()
	return pr, nil
}

// manifestHandle couples a loaded, MAC-verified manifest with the data
// key used to verify it.
type manifestHandle struct {
	m       apitypes.Manifest
	dataKey archive.DataKey
}

func (r *Restorer) loadManifest(ctx context.Context, client *s3.Client, base string, dk archive.DataKey) (*manifestHandle, error) {
	raw, err := client.GetObjectBytes(ctx, base+"/manifest.json")
	if err != nil {
		return nil, fmt.Errorf("restore: fetch manifest: %w", err)
	}
	var m apitypes.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("restore: parse manifest: %w", err)
	}
	if err := archive.VerifyManifestMAC(&m, dk); err != nil {
		return nil, fmt.Errorf("restore: manifest mac: %w", err)
	}
	return &manifestHandle{m: m, dataKey: dk}, nil
}

// streamParts returns the manifest parts of one archive stream (prefix
// matching e.g. "spec.json.enc."), in numeric order.
func streamParts(m *apitypes.Manifest, streamBase string) []string {
	prefix := streamBase + "."
	var names []string
	for _, p := range m.Parts {
		if strings.HasPrefix(p.Name, prefix) {
			names = append(names, p.Name)
		}
	}
	sort.Slice(names, func(i, j int) bool {
		return partIndex(names[i]) < partIndex(names[j])
	})
	return names
}

func partIndex(name string) int {
	var n int
	_, _ = fmt.Sscanf(name[strings.LastIndexByte(name, '.')+1:], "%d", &n)
	return n
}

// decryptStream decrypts one archive stream to a buffer, streaming it
// part by part from object storage. stream is the AEAD stream id used by
// the writer ("spec", "secrets", or "volume:<name>", guide §16.2);
// streamBase is the part-naming prefix (identical to stream except for
// volumes, where it is "volumes/<name>.tar.zst.enc").
func (r *Restorer) decryptStream(ctx context.Context, client *s3.Client, base string, v *manifestHandle, stream, streamBase string) ([]byte, error) {
	names := streamParts(&v.m, streamBase)
	if len(names) == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	parts := make([]io.Reader, 0, len(names))
	for _, n := range names {
		rc, err := r.openObject(ctx, client, base, n)
		if err != nil {
			return nil, err
		}
		parts = append(parts, rc)
	}
	var out bytes.Buffer
	if err := archive.DecryptStream(v.dataKey, v.m.BackupID, stream, parts, &out, archive.Options{}); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// buildCreateReq reconstructs the skeleton create request from the
// restored spec (the backup's compose, env, registry resources and
// friends), retargeted to this deployment id, start:false, and the
// hostnames/resources/env overrides applied. Everything else comes from
// the backup (guide §16.6).
func (r *Restorer) buildCreateReq(req RestoreRequest, overrides *apitypes.RestoreOverrides, spec []byte) (apitypes.DeploymentRequest, error) {
	var base apitypes.DeploymentRequest
	if err := json.Unmarshal(spec, &base); err != nil {
		return apitypes.DeploymentRequest{}, fmt.Errorf("restore: invalid spec: %w", err)
	}
	if base.Compose == "" {
		return apitypes.DeploymentRequest{}, fmt.Errorf("restore: spec has no compose; cannot restore")
	}
	base.DeploymentID = req.DeploymentID
	base.Start = boolPtr(false)
	base.RestoreFrom = nil
	base.Overrides = nil
	if overrides != nil {
		if overrides.Hostnames != nil {
			base.Hostnames = overrides.Hostnames
		}
		if overrides.Resources != nil {
			base.Resources = overrides.Resources
		}
		for k, v := range overrides.Env {
			if base.Env == nil {
				base.Env = map[string]string{}
			}
			base.Env[k] = v
		}
	}
	return base, nil
}

// stageVolumes extracts each restored volume archive into a staging tree
// next to its skeleton mountpoint (uid/gid shifted by the new
// deployment's id-map base), then asks the engine to atomically swap it
// in (guide §16.6: "extracts into a temporary directory and swaps it in
// only when complete"). A volume without an archive stream stays empty.
func (r *Restorer) stageVolumes(ctx context.Context, client *s3.Client, base string, v *manifestHandle, depID string, mounts map[string]string, idMapBase int) error {
	staged := make(map[string]string, len(mounts)) // vol base -> staged dir
	cleanup := func() {
		for _, dir := range staged {
			_ = os.RemoveAll(dir)
		}
	}
	for volBase, mountpoint := range mounts {
		streamBase := "volumes/" + volBase + ".tar.zst.enc"
		names := streamParts(&v.m, streamBase)
		if len(names) == 0 {
			continue // empty volume
		}
		parts := make([]io.Reader, 0, len(names))
		for _, n := range names {
			rc, err := r.openObject(ctx, client, base, n)
			if err != nil {
				cleanup()
				return err
			}
			parts = append(parts, rc)
		}
		// Stage inside the (empty) skeleton volume: the extracted tree
		// inherits the volume's filesystem and quota project, and the
		// engine's swap moves its entries up into place (keeping the
		// volume dir's owner/mode/project), see engine.swapTree.
		staging := filepath.Join(mountpoint, restoreStagingDir)
		_ = os.RemoveAll(staging)
		if err := os.MkdirAll(staging, 0o700); err != nil {
			cleanup()
			return err
		}
		if err := untarVolumeFromParts(ctx, v, "volume:"+volBase, parts, staging, idMapBase); err != nil {
			cleanup()
			return err
		}
		staged[volBase] = staging
	}
	if len(staged) == 0 {
		return nil
	}
	if err := r.engine.SwapInVolumes(ctx, depID, staged); err != nil {
		cleanup()
		return err
	}
	for _, dir := range staged {
		_ = os.RemoveAll(dir)
	}
	return nil
}

// untarVolumeFromParts decrypts a volume stream and untars it into dir in
// one pass, streaming part readers from DecryptStream into UntarVolume.
func untarVolumeFromParts(ctx context.Context, v *manifestHandle, stream string, parts []io.Reader, dir string, idMapBase int) error {
	pr, pw := io.Pipe()
	go func() {
		defer pw.Close()
		if err := archive.DecryptStream(v.dataKey, v.m.BackupID, stream, parts, pw, archive.Options{}); err != nil {
			_ = pw.CloseWithError(err)
		}
	}()
	err := archive.UntarVolume(ctx, pr, dir, archive.UntarOptions{UIDOffset: idMapBase, GIDOffset: idMapBase})
	_ = pr.Close()
	return err
}

func boolPtr(b bool) *bool { return &b }

// restoreStagingDir is the per-volume extraction dir, created inside the
// skeleton volume's mountpoint and removed once its entries are swapped
// in.
const restoreStagingDir = ".scagent-restore"

// classifyIntegrity maps the archive's integrity failures — a part whose
// size/sha256 does not match the manifest (or is missing), a manifest
// whose MAC does not verify (tampered, or the wrong key), or a chunk that
// fails AEAD authentication — to the canonical backup_verification_failed
// error (guide §20), so verify and restore operations fail with a code a
// CP can act on instead of "internal". Other errors pass through.
func classifyIntegrity(err error) error {
	if err == nil {
		return nil
	}
	var ae *apierr.Error
	if errors.As(err, &ae) {
		return err
	}
	var pm archive.ErrPartMismatch
	switch {
	case errors.As(err, &pm):
		return apierr.NewCode(apierr.BackupVerificationFailed,
			"backup part is missing or corrupt").WithDetails("part", pm.Name).WithCause(err)
	case errors.Is(err, archive.ErrManifestMAC):
		return apierr.NewCode(apierr.BackupVerificationFailed,
			"manifest authentication failed (tampered manifest or wrong key)").WithCause(err)
	case errors.Is(err, archive.ErrDecrypt):
		return apierr.NewCode(apierr.BackupVerificationFailed,
			"backup data failed authentication").WithCause(err)
	}
	return err
}
