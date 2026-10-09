// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/backup/archive"
	"github.com/RestlessDev/simple-container-agent/internal/backup/s3"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

const (
	// ConsistencyStop stops the stack for a consistent snapshot.
	ConsistencyStop = "stop"
	// ConsistencyHooks runs pre/post hooks in-container while running.
	ConsistencyHooks = "hooks"
	// ConsistencyLive archives running volumes directly.
	ConsistencyLive = "live"
)

// BackupResult is the operation result shape (guide §16.3).
type BackupResult struct {
	BackupID  string   `json:"backup_id"`
	Target    string   `json:"target"`
	Bytes     int64    `json:"bytes"`
	Volumes   []string `json:"volumes"`
	DurationS int64    `json:"duration_s"`
	Restarted bool     `json:"restarted"`
}

// BackupRequest is one backup attempt.
type BackupRequest struct {
	DeploymentID string
	Target       string
	Consistency  string
	Recipients   []archive.Recipient
	Note         string
}

// Credentials hold the unsealed access-key data for one target.
type Credentials struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
}

// VolumeReader is one volume's contents reader.
type VolumeReader struct {
	Name        string
	StagingSize int64 // staging bytes for stop mode
	Open        func(ctx context.Context) (io.ReadCloser, error)
}

// DeploymentOps are the lifecycle/volume primitives the orchestrator needs.
type DeploymentOps interface {
	StopWholeStack(ctx context.Context, depID string) (wasRunning bool, err error)
	StartWholeStack(ctx context.Context, depID string) error
	VolumeReaders(ctx context.Context, depID string) ([]VolumeReader, error)
}

// SpecProvider returns a deployment's normalized spec JSON.
type SpecProvider func(ctx context.Context, depID string) ([]byte, error)

// SecretProvider returns a deployment's secrets JSON.
type SecretProvider func(ctx context.Context, depID string) ([]byte, error)

// Orchestrator creates backups to an object store: it bridges the engine
// lifecycle, the encrypted archive format, and the S3 client. It is
// deliberately HTTP-free; the backupapi package wires it.
type Orchestrator struct {
	Targets        Store
	Deployment     DeploymentOps
	RecoveryPubKey *[32]byte // backup.recovery_public_key
	AllowInsecure  bool      // backup.allow_insecure_endpoint
	BandwidthLimit int64     // backup.bandwidth_limit_bytes_per_s
	StagingDir     string    // backup.staging_dir ("" disables the preflight)
	DataKeyRand    io.Reader
	Spec           SpecProvider
	Secret         SecretProvider
	AgentID        string
	AgentVersion   string
	Logger         *slog.Logger

	// ResolveCredentials returns unsealed credentials for a target, read at
	// use time so rotation works. Production decrypts the sealed at-rest
	// value with AAD agent|backup_target|<name>.
	ResolveCredentials func(ctx context.Context, targetName string) (Credentials, error)

	// ExitEventFn fires on completion (failed=false, non-nil result) or
	// failure (failed=true).
	ExitEventFn func(ctx context.Context, depID string, failed bool, result *BackupResult)

	mu   sync.Mutex
	busy map[string]bool
}

func (o *Orchestrator) logger() *slog.Logger {
	if o.Logger != nil {
		return o.Logger
	}
	return slog.New(slog.DiscardHandler)
}

// ErrBusy is returned when a backup is already in flight for a deployment.
var ErrBusy = errors.New("backup: a backup is already in progress")

// RunToBackup does one backup end to end (guide §16.3). It always leaves
// the stack running; a stack already stopped stays stopped.
func (o *Orchestrator) RunToBackup(ctx context.Context, req BackupRequest) (*BackupResult, error) {
	if req.Consistency == "" {
		req.Consistency = ConsistencyStop
	}
	if req.Consistency != ConsistencyStop && req.Consistency != ConsistencyHooks && req.Consistency != ConsistencyLive {
		return nil, fmt.Errorf("backup: unsupported consistency %q", req.Consistency)
	}

	o.mu.Lock()
	if o.busy == nil {
		o.busy = map[string]bool{}
	}
	if o.busy[req.DeploymentID] {
		o.mu.Unlock()
		return nil, ErrBusy
	}
	o.busy[req.DeploymentID] = true
	o.mu.Unlock()
	defer func() {
		o.mu.Lock()
		delete(o.busy, req.DeploymentID)
		o.mu.Unlock()
	}()

	start := time.Now()
	target, err := o.Targets.Get(ctx, req.Target)
	if err != nil {
		return nil, err
	}

	recipients, err := unionRecipients(req.Recipients, target.Recipients, o.RecoveryPubKey)
	if err != nil {
		return nil, err
	}
	if len(recipients) == 0 {
		return nil, errors.New("backup: no recipients to encrypt to")
	}

	backupID := backupIDFor(time.Now())
	client, dk, err := o.prepare(ctx, target)
	if err != nil {
		return nil, err
	}
	base := o.objectBase(target, req.DeploymentID, backupID)

	if req.Consistency == ConsistencyStop && o.StagingDir != "" {
		vols, verr := o.Deployment.VolumeReaders(ctx, req.DeploymentID)
		if verr != nil {
			return nil, verr
		}
		var need int64
		for _, v := range vols {
			need += v.StagingSize
		}
		if avail := freeDisk(o.StagingDir); avail >= 0 && need > avail {
			return nil, insufficientCapacity(need, avail)
		}
	}

	result, err := o.run(ctx, req, target, recipients, backupID, base, client, dk)
	if result == nil {
		result = &BackupResult{BackupID: backupID, Target: req.Target}
	}
	result.DurationS = int64(time.Since(start) / time.Second)
	if o.ExitEventFn != nil {
		o.ExitEventFn(ctx, req.DeploymentID, err != nil, result)
	}
	return result, err
}

func (o *Orchestrator) run(ctx context.Context, req BackupRequest, target Target, recipients []archive.Recipient, backupID, base string, client *s3.Client, dk archive.DataKey) (*BackupResult, error) {
	vols, err := o.Deployment.VolumeReaders(ctx, req.DeploymentID)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(vols))
	for _, v := range vols {
		names = append(names, v.Name)
	}
	sort.Strings(names)
	result := &BackupResult{BackupID: backupID, Target: req.Target, Volumes: names}

	var parts []archive.PartInfo
	var totalBytes int64

	switch req.Consistency {
	case ConsistencyStop:
		wasRunning, serr := o.Deployment.StopWholeStack(ctx, req.DeploymentID)
		if serr != nil {
			return nil, serr
		}
		restarted := false
		restart := func() {
			if wasRunning && !restarted {
				restarted = true
				_ = o.Deployment.StartWholeStack(ctx, req.DeploymentID)
			}
		}
		defer restart()

		staging := &stagingSink{dir: o.StagingDir}
		if err := o.writeAll(ctx, req.DeploymentID, backupID, vols, dk, staging, &parts, &totalBytes); err != nil {
			return result, err
		}
		restart()
		result.Restarted = restarted
		if err := o.uploadStaged(ctx, client, base, staging, &totalBytes); err != nil {
			return result, err
		}
		_ = parts
	case ConsistencyHooks, ConsistencyLive:
		sink := &objectSink{client: client, ctx: ctx, base: base}
		if err := o.writeAll(ctx, req.DeploymentID, backupID, vols, dk, sink, &parts, &totalBytes); err != nil {
			return result, err
		}
	default:
		return nil, fmt.Errorf("backup: unsupported consistency %q", req.Consistency)
	}

	if err := o.uploadManifest(ctx, client, dk, req, recipients, backupID, base, parts, totalBytes); err != nil {
		return result, err
	}
	result.Bytes = totalBytes
	return result, nil
}

// writeAll produces spec, secrets, then each volume as encrypted parts.
func (o *Orchestrator) writeAll(ctx context.Context, depID, backupID string, vols []VolumeReader, dk archive.DataKey, sink archive.PartSink, parts *[]archive.PartInfo, total *int64) error {
	spec, err := o.specBytes(ctx, depID)
	if err != nil {
		return err
	}
	secrets, err := o.secretBytes(ctx, depID)
	if err != nil {
		return err
	}
	for name, payload := range map[string][]byte{
		"spec.json.enc":    spec,
		"secrets.json.enc": secrets,
	} {
		p, size, err := archive.EncryptStream(dk, backupID, name, name, bytes.NewReader(payload), sink, archive.Options{})
		if err != nil {
			return err
		}
		*parts = append(*parts, p...)
		*total += size
	}
	for _, v := range vols {
		rc, err := v.Open(ctx)
		if err != nil {
			return err
		}
		streamBase := "volumes/" + v.Name + ".tar.zst.enc"
		p, size, err := archive.EncryptStream(dk, backupID, "volume:"+v.Name, streamBase, rc, sink, archive.Options{})
		cerr := rc.Close()
		if err != nil {
			return err
		}
		if cerr != nil {
			return cerr
		}
		*parts = append(*parts, p...)
		*total += size
	}
	return nil
}

// uploadManifest writes manifest.json last: the commit point.
func (o *Orchestrator) uploadManifest(ctx context.Context, client *s3.Client, dk archive.DataKey, req BackupRequest, recipients []archive.Recipient, backupID, base string, parts []archive.PartInfo, totalBytes int64) error {
	return uploadManifest(ctx, client, dk, req, recipients, backupID, base, partsToManifestParts(parts), totalBytes, o.AgentID, o.AgentVersion)
}

// uploadStaged uploads temp-staged parts from a stop-mode backup.
func (o *Orchestrator) uploadStaged(ctx context.Context, client *s3.Client, base string, staging *stagingSink, total *int64) error {
	names := staging.names()
	sort.Strings(names)
	partBuf := make([]byte, staging.maxPart)
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(staging.dir, name))
		if err != nil {
			return err
		}
		if err := client.PutObject(ctx, base+"/"+name, data); err != nil {
			return err
		}
		*total += int64(len(data))
		_ = partBuf
		_ = os.Remove(filepath.Join(staging.dir, name))
	}
	return nil
}

func (o *Orchestrator) prepare(ctx context.Context, target Target) (*s3.Client, archive.DataKey, error) {
	dc, err := o.resolveCredentials(ctx, target.Name)
	if err != nil {
		return nil, archive.DataKey{}, err
	}
	client, err := s3.New(s3.Options{
		Endpoint:                target.Endpoint,
		Region:                  target.Region,
		Bucket:                  target.Bucket,
		PathStyle:               target.PathStyle,
		AccessKey:               dc.AccessKeyID,
		SecretKey:               &dc.SecretAccessKey,
		Insecure:                o.AllowInsecure,
		BandwidthLimitBytesPerS: o.BandwidthLimit,
	})
	if err != nil {
		return nil, archive.DataKey{}, err
	}
	rnd := o.DataKeyRand
	dk, err := archive.NewDataKey(rnd)
	if err != nil {
		return nil, archive.DataKey{}, err
	}
	return client, dk, nil
}

func (o *Orchestrator) resolveCredentials(ctx context.Context, targetName string) (Credentials, error) {
	if o.ResolveCredentials != nil {
		return o.ResolveCredentials(ctx, targetName)
	}
	return Credentials{AccessKeyID: "unset", SecretAccessKey: "unset"}, nil
}

func (o *Orchestrator) objectBase(target Target, depID, backupID string) string {
	return strings.TrimSuffix(target.Prefix, "/") + "/" + depID + "/" + backupID
}

func (o *Orchestrator) specBytes(ctx context.Context, depID string) ([]byte, error) {
	if o.Spec != nil {
		return o.Spec(ctx, depID)
	}
	return []byte("{}"), nil
}

func (o *Orchestrator) secretBytes(ctx context.Context, depID string) ([]byte, error) {
	if o.Secret != nil {
		return o.Secret(ctx, depID)
	}
	return []byte("{}"), nil
}

// ---- sinks ----

// stagingSink writes each part to a local temp file (stop mode).
type stagingSink struct {
	dir     string
	maxPart int
}

func (s *stagingSink) NewPart(name string) (io.WriteCloser, error) {
	if s.dir == "" {
		s.dir = os.TempDir()
	}
	_ = os.MkdirAll(s.dir, 0o700)
	f, err := os.Create(filepath.Join(s.dir, safeName(name)))
	if err != nil {
		return nil, err
	}
	return &countingWriter{w: f, up: &s.maxPart}, nil
}

func (s *stagingSink) names() []string {
	entries, _ := os.ReadDir(s.dir)
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// objectSink uploads each part straight to the object store.
type objectSink struct {
	client *s3.Client
	ctx    context.Context
	base   string
	limit  int64
}

func (s *objectSink) NewPart(name string) (io.WriteCloser, error) {
	pr, pw := io.Pipe()
	go func() {
		err := s.client.UploadStream(s.ctx, s.base+"/"+name, pr)
		if err != nil {
			_ = pr.CloseWithError(err)
		}
	}()
	return &pipeWriter{pw: pw}, nil
}

// countingWriter tracks max written size and forwards writes to a sink.
type countingWriter struct {
	w  io.WriteCloser
	up *int
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if n > *c.up {
		*c.up = n
	}
	return n, err
}
func (c *countingWriter) Close() error { return c.w.Close() }

// pipeWriter forwards stream tees to a pipe and closes it on Close.
type pipeWriter struct {
	pw *io.PipeWriter
}

func (p *pipeWriter) Write(b []byte) (int, error) { return p.pw.Write(b) }
func (p *pipeWriter) Close() error                { return p.pw.Close() }

// ---- helpers ----

func safeName(name string) string {
	return strings.ReplaceAll(strings.ReplaceAll(name, "/", "_"), string(os.PathSeparator), "_")
}

func unionRecipients(request, target []archive.Recipient, recovery *[32]byte) ([]archive.Recipient, error) {
	byKid := map[string]archive.Recipient{}
	var order []string

	add := func(r archive.Recipient) error {
		if prev, ok := byKid[r.KeyID]; ok {
			if prev.Pub != r.Pub {
				return fmt.Errorf("backup: recipient key %q conflicts", r.KeyID)
			}
			return nil
		}
		byKid[r.KeyID] = r
		order = append(order, r.KeyID)
		return nil
	}

	for _, r := range request {
		if err := add(r); err != nil {
			return nil, err
		}
	}
	for _, r := range target {
		if err := add(r); err != nil {
			return nil, err
		}
	}
	if recovery != nil {
		_ = add(archive.Recipient{KeyID: "recovery", Pub: *recovery})
	}
	out := make([]archive.Recipient, 0, len(order))
	for _, kid := range order {
		out = append(out, byKid[kid])
	}
	return out, nil
}

func backupIDFor(t time.Time) string {
	return t.UTC().Format("2006-01-02T15-04-05Z")
}

func freeDisk(dir string) int64 {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(dir, &stat); err != nil {
		return -1
	}
	return int64(stat.Bavail) * int64(stat.Bsize)
}

type capacityError struct {
	resource  string
	required  int64
	available int64
}

func (e *capacityError) Error() string {
	return fmt.Sprintf("backup: insufficient %s capacity: need %d, have %d", e.resource, e.required, e.available)
}

func insufficientCapacity(required, available int64) error {
	return &capacityError{resource: "disk", required: required, available: available}
}

func partsToManifestParts(parts []archive.PartInfo) []apitypes.ManifestPart {
	out := make([]apitypes.ManifestPart, 0, len(parts))
	for _, p := range parts {
		out = append(out, apitypes.ManifestPart{Name: p.Name, Size: p.Size, SHA256: p.SHA256})
	}
	return out
}

func volumeNames(v []VolumeReader) []string {
	out := make([]string, 0, len(v))
	for _, x := range v {
		out = append(out, x.Name)
	}
	return out
}
