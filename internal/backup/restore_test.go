// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/backup/archive"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// fakeRestoreEngine records the restore order and answers the skeleton
// the pipeline needs.
type fakeRestoreEngine struct {
	mu          sync.Mutex
	order       []string
	idMapBase   int
	mounts      map[string]string // vol base -> mountpoint
	skeletonReq *apitypes.DeploymentRequest
	swapDep     string
	swapLog     map[string]string // vol base -> staged dir
	resealed    []byte
	depResult   *apitypes.Deployment
	failSwap    error
	failCreate  error
	failReseal  error
	failBuild   error
}

func (f *fakeRestoreEngine) CreateSkeleton(ctx context.Context, req apitypes.DeploymentRequest) (int, map[string]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.order = append(f.order, "skeleton")
	f.skeletonReq = &req
	return f.idMapBase, f.mounts, f.failCreate
}

func (f *fakeRestoreEngine) SwapInVolumes(ctx context.Context, depID string, staged map[string]string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.order = append(f.order, "swap")
	f.swapDep = depID
	f.swapLog = staged
	return f.failSwap
}

func (f *fakeRestoreEngine) BuildStack(ctx context.Context, depID string, start bool, overrides *apitypes.RestoreOverrides) (*apitypes.Deployment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.order = append(f.order, "build")
	if f.failBuild != nil {
		return nil, f.failBuild
	}
	out := f.depResult
	if out == nil {
		out = &apitypes.Deployment{DeploymentID: depID, State: apitypes.StateRunning}
	}
	return out, nil
}

func (f *fakeRestoreEngine) ResealSecrets(ctx context.Context, depID string, secrets []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.order = append(f.order, "reseal")
	f.resealed = secrets
	return f.failReseal
}

func (f *fakeRestoreEngine) Lock(depID string) func() {
	f.mu.Lock()
	f.order = append(f.order, "lock")
	f.mu.Unlock()
	return func() {
		f.mu.Lock()
		f.order = append(f.order, "unlock")
		f.mu.Unlock()
	}
}

func (f *fakeRestoreEngine) DeleteSkeleton(ctx context.Context, depID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.order = append(f.order, "delete")
	return nil
}

// tarVolumeFor returns a bytes.Reader holding a real zstd-tar of a temp
// directory containing one file, so restore's untar round-trips.
func tarVolumeFor(t *testing.T, content string) *bytes.Reader {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "data.txt"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := archive.TarVolume(context.Background(), dir, &buf, archive.TarOptions{}); err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(buf.Bytes())
}

// restoreTestHarness makes a stop-mode backup of a deployment with one
// volume and returns a Restorer wired to a fake engine and the data key
// (plus the real backup id), so tests can verify and restore it back out.
func restoreTestHarness(t *testing.T, dep *fakeDeployment) (*Restorer, *fakeRestoreEngine, archive.DataKey, string) {
	o, _, stores := newOrchestrator(t, dep, []archive.Recipient{{KeyID: "b2-key", Pub: pub32(2)}})
	res, err := o.RunToBackup(context.Background(), BackupRequest{
		DeploymentID: "app-7f3a9c", Target: "b2", Consistency: "stop",
		Recipients: []archive.Recipient{{KeyID: "app-1", Pub: pub32(1)}},
	})
	if err != nil {
		t.Fatalf("backup: %v", err)
	}

	dk, err := archive.NewDataKey(bytes.NewReader(bytes.Repeat([]byte{7}, 400)))
	if err != nil {
		t.Fatalf("dk: %v", err)
	}
	eng := &fakeRestoreEngine{idMapBase: 2000000, mounts: map[string]string{"pgdata": filepath.Join(t.TempDir(), "pgdata")}}
	r := &Restorer{
		Store: stores,
		ResolveCredentials: func(ctx context.Context, name string) (Credentials, error) {
			return Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}, nil
		},
		AllowInsecureEndpoint: true,
		engine:                eng,
	}
	return r, eng, dk, res.BackupID
}

func TestRestore_VerifyReturnsPartAndByteAccounting(t *testing.T) {
	dep := &fakeDeployment{vols: []VolumeReader{{
		Name: "pgdata",
		Open: func(ctx context.Context) (io.ReadCloser, error) {
			return io.NopCloser(tarVolumeFor(t, "db-data-hello")), nil
		},
	}}}
	r, _, dk, backupID := restoreTestHarness(t, dep)
	res, err := r.Verify(context.Background(), VerifyRequest{
		Target: "b2", DeploymentID: "app-7f3a9c", BackupID: backupID, DataKey: dk,
	})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !res.OK {
		t.Fatal("expected ok")
	}
	if res.Parts < 3 {
		t.Fatalf("expected spec+secrets+volume parts, got %d", res.Parts)
	}
	if res.Bytes <= 0 {
		t.Fatalf("expected bytes > 0, got %d", res.Bytes)
	}
}

func TestRestore_VerifiesMACAndRejectsTamperedManifest(t *testing.T) {
	dep := &fakeDeployment{vols: []VolumeReader{{
		Name: "pgdata",
		Open: func(ctx context.Context) (io.ReadCloser, error) {
			return io.NopCloser(tarVolumeFor(t, "db-data-hello")), nil
		},
	}}}
	r, _, _, backupID := restoreTestHarness(t, dep)

	// Wrong data key: manifest MAC must fail.
	_, err := r.Verify(context.Background(), VerifyRequest{
		Target: "b2", DeploymentID: "app-7f3a9c", BackupID: backupID,
		DataKey: pub32(9),
	})
	if err == nil {
		t.Fatal("expected verify to reject a wrong data key")
	}
	if !errors.Is(err, archive.ErrManifestMAC) {
		t.Fatalf("expected manifest mac error, got %v", err)
	}
	if ae := apierr.From(err); ae.Code != apierr.BackupVerificationFailed {
		t.Fatalf("code = %s, want backup_verification_failed", ae.Code)
	}
}

// A part whose bytes no longer match the manifest fails verification
// with the canonical backup_verification_failed code (guide §20).
func TestVerify_CorruptPartIsBackupVerificationFailed(t *testing.T) {
	dep := &fakeDeployment{vols: []VolumeReader{{
		Name: "pgdata",
		Open: func(ctx context.Context) (io.ReadCloser, error) {
			return io.NopCloser(tarVolumeFor(t, "db-data-hello")), nil
		},
	}}}
	o, f, stores := newOrchestrator(t, dep, nil)
	res, err := o.RunToBackup(context.Background(), BackupRequest{
		DeploymentID: "app-7f3a9c", Target: "b2", Consistency: "stop",
		Recipients: []archive.Recipient{{KeyID: "app-1", Pub: pub32(1)}},
	})
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	dk, _ := archive.NewDataKey(bytes.NewReader(bytes.Repeat([]byte{7}, 400)))
	r := &Restorer{
		Store: stores,
		ResolveCredentials: func(ctx context.Context, name string) (Credentials, error) {
			return Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "x"}, nil
		},
		AllowInsecureEndpoint: true,
	}
	f.mu.Lock()
	corrupted := false
	for k, v := range f.objects {
		if strings.HasSuffix(k, "pgdata.tar.zst.enc.000") {
			v[len(v)-1] ^= 0xff
			corrupted = true
		}
	}
	f.mu.Unlock()
	if !corrupted {
		t.Fatal("no volume part to corrupt")
	}
	_, err = r.Verify(context.Background(), VerifyRequest{
		Target: "b2", DeploymentID: "app-7f3a9c", BackupID: res.BackupID, DataKey: dk,
	})
	if err == nil {
		t.Fatal("verify accepted a corrupt part")
	}
	ae := apierr.From(err)
	if ae.Code != apierr.BackupVerificationFailed {
		t.Fatalf("code = %s (%v), want backup_verification_failed", ae.Code, err)
	}
	if ae.Details["part"] != "volumes/pgdata.tar.zst.enc.000" {
		t.Fatalf("details = %v, want the corrupt part named", ae.Details)
	}
}

func TestRestore_ReconstructsRequestAndRunsEnginePipeline(t *testing.T) {
	dep := &fakeDeployment{vols: []VolumeReader{{
		Name: "pgdata",
		Open: func(ctx context.Context) (io.ReadCloser, error) {
			return io.NopCloser(tarVolumeFor(t, "db-data-hello")), nil
		},
	}}}
	r, eng, dk, backupID := restoreTestHarness(t, dep)
	depRes, err := r.Restore(context.Background(), RestoreRequest{
		DeploymentID: "app-7f3a9c-new", SourceDeploymentID: "app-7f3a9c", Target: "b2", BackupID: backupID,
		Start: true, DataKey: dk,
	}, nil)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if depRes.DeploymentID != "app-7f3a9c-new" {
		t.Fatalf("result deployment = %q", depRes.DeploymentID)
	}
	eng.mu.Lock()
	defer eng.mu.Unlock()
	// The whole pipeline runs under the per-deployment lock.
	wantOrder := []string{"lock", "skeleton", "swap", "reseal", "build", "unlock"}
	got := append([]string(nil), eng.order...)
	if !equalStrings(got, wantOrder) {
		t.Fatalf("order = %v, want %v", got, wantOrder)
	}
	if eng.skeletonReq == nil {
		t.Fatal("skeleton request not recorded")
	}
	if eng.skeletonReq.DeploymentID != "app-7f3a9c-new" {
		t.Fatalf("skeleton dep = %q", eng.skeletonReq.DeploymentID)
	}
	if eng.skeletonReq.Start == nil || *eng.skeletonReq.Start {
		t.Fatal("skeleton must be start:false")
	}
	if eng.swapDep != "app-7f3a9c-new" {
		t.Fatalf("swap must target the NEW deployment id (got %q)", eng.swapDep)
	}
	if len(eng.swapLog) != 1 {
		t.Fatalf("expected 1 staged volume, got %d", len(eng.swapLog))
	}
	if _, ok := eng.swapLog["pgdata"]; !ok {
		t.Fatalf("expected a staged tree for pgdata, got %v", eng.swapLog)
	}
	if string(eng.resealed) != `{"s":"v"}` {
		t.Fatalf("resealed secrets = %q", eng.resealed)
	}
}

func TestRestore_FailedBuildCleansUpSkeleton(t *testing.T) {
	dep := &fakeDeployment{vols: []VolumeReader{{
		Name: "pgdata",
		Open: func(ctx context.Context) (io.ReadCloser, error) {
			return io.NopCloser(tarVolumeFor(t, "db-data-hello")), nil
		},
	}}}
	r, eng, dk, backupID := restoreTestHarness(t, dep)
	eng.failBuild = errors.New("boom")
	_, err := r.Restore(context.Background(), RestoreRequest{
		DeploymentID: "app-new", SourceDeploymentID: "app-7f3a9c", Target: "b2", BackupID: backupID,
		DataKey: dk,
	}, nil)
	if err == nil {
		t.Fatal("expected restore to fail")
	}
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if !containsString(eng.order, "delete") {
		t.Fatalf("expected DeleteSkeleton on failure, order = %v", eng.order)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func containsString(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
