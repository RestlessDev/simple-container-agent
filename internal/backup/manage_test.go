// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/backup/archive"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// refuse makes the store refuse one method on keys that end with suffix.
func refuse(method, suffix string) func(string, string) bool {
	return func(m, key string) bool { return m == method && strings.HasSuffix(key, suffix) }
}

func oneVolume(t *testing.T) *fakeDeployment {
	t.Helper()
	return &fakeDeployment{vols: []VolumeReader{{
		Name: "pgdata",
		Open: func(context.Context) (io.ReadCloser, error) { return io.NopCloser(tarVolumeFor(t, "db-data")), nil },
	}}}
}

func stopRequest() BackupRequest {
	return BackupRequest{DeploymentID: "app-1", Target: "b2", Recipients: []archive.Recipient{{KeyID: "k", Pub: pub32(1)}}}
}

// restorerFor returns a Restorer on the store that o writes to.
func restorerFor(o *Orchestrator, eng *fakeRestoreEngine) *Restorer {
	r := NewRestorer(eng)
	r.Store, r.ResolveCredentials, r.AllowInsecureEndpoint = o.Targets, o.ResolveCredentials, true
	return r
}

func TestListAndDeleteBackups(t *testing.T) {
	o, f, _ := newOrchestrator(t, oneVolume(t), nil)
	ctx := context.Background()
	res, err := o.RunToBackup(ctx, stopRequest())
	if err != nil {
		t.Fatal(err)
	}
	put := func(key string, m apitypes.Manifest) {
		t.Helper()
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		f.objects["prod/app-1/"+key+"/manifest.json"] = b
	}
	put("older", apitypes.Manifest{DeploymentID: "app-1", BackupID: "older", CreatedAt: time.Now().Add(-time.Hour)})
	put("foreign", apitypes.Manifest{DeploymentID: "app-2", BackupID: "foreign"})
	f.objects["prod/app-1/broken/manifest.json"] = []byte("[")
	r := restorerFor(o, nil)

	list := func() string {
		t.Helper()
		infos, err := r.ListBackups(ctx, "b2", "app-1")
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, i := range infos {
			ids = append(ids, i.BackupID)
		}
		return strings.Join(ids, " ")
	}
	if got, want := list(), res.BackupID+" older"; got != want {
		t.Errorf("backups = %s, want %s", got, want)
	}
	f.fail = refuse(http.MethodGet, "older/manifest.json")
	if got := list(); got != res.BackupID {
		t.Errorf("with an unreadable manifest = %s", got)
	}

	// The manifest goes first, so a deletion that breaks off leaves nothing
	// that looks like a backup.
	f.fail = refuse(http.MethodDelete, "spec.json.enc.000")
	if _, err := r.DeleteBackup(ctx, "b2", "app-1", res.BackupID); err == nil {
		t.Error("a part that cannot be deleted: no error")
	}
	f.fail = nil
	if got := list(); got != "older" {
		t.Errorf("after half a deletion = %s", got)
	}
	var ae *apierr.Error
	if _, err := r.DeleteBackup(ctx, "b2", "app-1", res.BackupID); !errors.As(err, &ae) || ae.Code != apierr.NotFound {
		t.Errorf("deleting it again: %v, want not found", err)
	}
	if got, err := r.DeleteBackup(ctx, "b2", "app-1", "older"); err != nil || got.Objects != 1 || got.Target != "b2" {
		t.Errorf("DeleteBackup = %+v, %v", got, err)
	}

	for method, suffix := range map[string]string{http.MethodHead: "manifest.json", http.MethodDelete: "manifest.json", http.MethodGet: ""} {
		put("next", apitypes.Manifest{DeploymentID: "app-1", BackupID: "next"})
		f.fail = refuse(method, suffix)
		if _, err := r.DeleteBackup(ctx, "b2", "app-1", "next"); err == nil {
			t.Errorf("%s refused: no error", method)
		}
	}
	f.fail = refuse(http.MethodGet, "")
	if _, err := r.ListBackups(ctx, "b2", "app-1"); err == nil {
		t.Error("a list that is refused: no error")
	}
}

func TestRestorer_TargetProblems(t *testing.T) {
	o, _, stores := newOrchestrator(t, oneVolume(t), nil)
	ctx := context.Background()
	stores.targets["bad"] = Target{Name: "bad", Endpoint: "ftp://x", Bucket: "b"}
	for name, change := range map[string]func(*Restorer) string{
		"unknown target":  func(*Restorer) string { return "nope" },
		"bad endpoint":    func(*Restorer) string { return "bad" },
		"no credentials":  func(r *Restorer) string { r.ResolveCredentials = nil; return "b2" },
		"bad credentials": func(r *Restorer) string { r.ResolveCredentials = noCredentials; return "b2" },
	} {
		r := restorerFor(o, &fakeRestoreEngine{})
		target := change(r)
		if _, err := r.ListBackups(ctx, target, "app-1"); err == nil {
			t.Errorf("%s: list: no error", name)
		}
		if _, err := r.DeleteBackup(ctx, target, "app-1", "x"); err == nil {
			t.Errorf("%s: delete: no error", name)
		}
		if _, err := r.Verify(ctx, VerifyRequest{Target: target}); err == nil {
			t.Errorf("%s: verify: no error", name)
		}
		if _, err := r.Restore(ctx, RestoreRequest{Target: target}, nil); err == nil {
			t.Errorf("%s: restore: no error", name)
		}
	}
	if _, err := (&Restorer{}).Restore(ctx, RestoreRequest{}, nil); err == nil {
		t.Error("no engine: no error")
	}
}

func noCredentials(context.Context, string) (Credentials, error) {
	return Credentials{}, errors.New("cannot unseal")
}

// Whatever fails, a stack that ran before a stop-mode backup is started
// again, nothing is left in the staging directory, and no manifest makes
// the rest look like a backup.
func TestBackup_StopModeFailures(t *testing.T) {
	broken := errors.New("broken")
	fails := func(context.Context, string) ([]byte, error) { return nil, broken }
	for name, change := range map[string]func(*Orchestrator, *fakeDeployment, *fakeS3Server){
		"stop":    func(_ *Orchestrator, d *fakeDeployment, _ *fakeS3Server) { d.stopErr = broken },
		"spec":    func(o *Orchestrator, _ *fakeDeployment, _ *fakeS3Server) { o.Spec = fails },
		"secrets": func(o *Orchestrator, _ *fakeDeployment, _ *fakeS3Server) { o.Secret = fails },
		"open volume": func(_ *Orchestrator, d *fakeDeployment, _ *fakeS3Server) {
			d.vols[0].Open = func(context.Context) (io.ReadCloser, error) { return nil, broken }
		},
		"read volume": func(_ *Orchestrator, d *fakeDeployment, _ *fakeS3Server) {
			d.vols[0].Open = func(context.Context) (io.ReadCloser, error) { return brokenVolume{readErr: broken}, nil }
		},
		"close volume": func(_ *Orchestrator, d *fakeDeployment, _ *fakeS3Server) {
			d.vols[0].Open = func(context.Context) (io.ReadCloser, error) { return brokenVolume{io.EOF, broken}, nil }
		},
		"upload": func(_ *Orchestrator, _ *fakeDeployment, f *fakeS3Server) {
			f.fail = refuse(http.MethodPut, "spec.json.enc.000")
		},
		"manifest": func(_ *Orchestrator, _ *fakeDeployment, f *fakeS3Server) {
			f.fail = refuse(http.MethodPut, "manifest.json")
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := oneVolume(t)
			o, f, _ := newOrchestrator(t, d, nil)
			change(o, d, f)
			failed := false
			o.ExitEventFn = func(_ context.Context, _ string, f bool, _ *BackupResult) { failed = f }
			if _, err := o.RunToBackup(context.Background(), stopRequest()); err == nil {
				t.Fatal("no error")
			}
			if !failed || o.Busy() {
				t.Errorf("reported as failed: %v, still busy: %v", failed, o.Busy())
			}
			if d.stopped {
				t.Error("the stack was left stopped")
			}
			for key := range f.objects {
				if strings.HasSuffix(key, "manifest.json") {
					t.Errorf("%s was uploaded", key)
				}
			}
			if left, _ := os.ReadDir(o.StagingDir); len(left) != 0 {
				t.Errorf("left in the staging directory: %v", left)
			}
		})
	}
}

// brokenVolume is a volume archive that ends or closes with an error.
type brokenVolume struct{ readErr, closeErr error }

func (b brokenVolume) Read([]byte) (int, error) { return 0, b.readErr }
func (b brokenVolume) Close() error             { return b.closeErr }

// A stack that does not start again is not reported as restarted.
func TestBackup_RestartFails(t *testing.T) {
	d := oneVolume(t)
	d.startErr = errors.New("image is gone")
	o, _, _ := newOrchestrator(t, d, nil)
	res, err := o.RunToBackup(context.Background(), stopRequest())
	if err != nil {
		t.Fatal(err)
	}
	if res.Restarted || d.startCount != 2 {
		t.Errorf("restarted = %v after %d attempts, want false after 2", res.Restarted, d.startCount)
	}
}

func TestBackup_RefusedBeforeItStarts(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Orchestrator, *fakeDeployment, *BackupRequest){
		"consistency":     func(_ *Orchestrator, _ *fakeDeployment, r *BackupRequest) { r.Consistency = "bogus" },
		"unknown target":  func(_ *Orchestrator, _ *fakeDeployment, r *BackupRequest) { r.Target = "nope" },
		"no recipients":   func(_ *Orchestrator, _ *fakeDeployment, r *BackupRequest) { r.Recipients = nil },
		"bad credentials": func(o *Orchestrator, _ *fakeDeployment, _ *BackupRequest) { o.ResolveCredentials = noCredentials },
		"plain HTTP":      func(o *Orchestrator, _ *fakeDeployment, _ *BackupRequest) { o.AllowInsecure = false },
		"no data key":     func(o *Orchestrator, _ *fakeDeployment, _ *BackupRequest) { o.DataKeyRand = strings.NewReader("") },
		"volumes":         func(_ *Orchestrator, d *fakeDeployment, _ *BackupRequest) { d.volsErr = errors.New("podman is down") },
		"volumes, live": func(_ *Orchestrator, d *fakeDeployment, r *BackupRequest) {
			d.volsErr, r.Consistency = errors.New("podman is down"), ConsistencyLive
		},
		"disk space": func(_ *Orchestrator, d *fakeDeployment, _ *BackupRequest) { d.vols[0].StagingSize = 1 << 62 },
		"two keys with one name": func(_ *Orchestrator, _ *fakeDeployment, r *BackupRequest) {
			r.Recipients = append(r.Recipients, archive.Recipient{KeyID: "k", Pub: pub32(2)})
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := oneVolume(t)
			o, f, _ := newOrchestrator(t, d, nil)
			req := stopRequest()
			change(o, d, &req)
			if _, err := o.RunToBackup(context.Background(), req); err == nil {
				t.Error("no error")
			}
			if d.stopCount != 0 || len(f.objects) != 0 {
				t.Errorf("%d stops, %d uploads", d.stopCount, len(f.objects))
			}
		})
	}
	// The target's recipients must not clash with the request's either.
	d := oneVolume(t)
	o, _, _ := newOrchestrator(t, d, []archive.Recipient{{KeyID: "k", Pub: pub32(2)}})
	if _, err := o.RunToBackup(context.Background(), stopRequest()); err == nil {
		t.Error("a clash with the target's key: no error")
	}
	// A staging path that is a file fails the backup, and the stack runs on.
	o, _, _ = newOrchestrator(t, d, nil)
	o.StagingDir = filepath.Join(file, "sub")
	if _, err := o.RunToBackup(context.Background(), stopRequest()); err == nil || d.stopped {
		t.Errorf("a file as staging directory: %v, stopped %v", err, d.stopped)
	}
	if freeDisk(filepath.Join(file, "sub")) != -1 {
		t.Error("free space of a missing directory")
	}
	if _, err := (&stagingSink{parent: filepath.Join(file, "sub")}).NewPart("x"); err == nil {
		t.Error("no staging directory: no error")
	}
}

// A live backup streams to the store; an upload that is refused fails it.
func TestBackup_LiveUploadRefused(t *testing.T) {
	d := oneVolume(t)
	o, f, _ := newOrchestrator(t, d, nil)
	o.Spec, o.Secret, o.ResolveCredentials = nil, nil, nil
	req := stopRequest()
	req.Consistency = ConsistencyLive
	if _, err := o.RunToBackup(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	f.fail = refuse(http.MethodPost, "pgdata.tar.zst.enc.000")
	if _, err := o.RunToBackup(context.Background(), req); err == nil {
		t.Error("a refused upload: no error")
	}
	if d.stopCount != 0 {
		t.Error("a live backup stopped the stack")
	}
}

// Each failing step ends the restore; from the moment the new deployment
// exists, a failure also removes it.
func TestRestore_Failures(t *testing.T) {
	broken := errors.New("broken")
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		change  func(*fakeRestoreEngine, *fakeS3Server)
		spec    string
		removed bool
	}{
		"manifest": {change: func(_ *fakeRestoreEngine, f *fakeS3Server) { f.fail = refuse(http.MethodGet, "manifest.json") }},
		"manifest is not JSON": {change: func(_ *fakeRestoreEngine, f *fakeS3Server) {
			for k := range f.objects {
				if strings.HasSuffix(k, "manifest.json") {
					f.objects[k] = []byte("[")
				}
			}
		}},
		"spec":             {change: func(_ *fakeRestoreEngine, f *fakeS3Server) { f.fail = refuse(http.MethodGet, "spec.json.enc.000") }},
		"secrets":          {change: func(_ *fakeRestoreEngine, f *fakeS3Server) { f.fail = refuse(http.MethodGet, "secrets.json.enc.000") }},
		"volume":           {change: func(_ *fakeRestoreEngine, f *fakeS3Server) { f.fail = refuse(http.MethodGet, "pgdata.tar.zst.enc.000") }},
		"spec is not JSON": {spec: "["},
		"no compose":       {spec: "{}"},
		"create":           {change: func(e *fakeRestoreEngine, _ *fakeS3Server) { e.failCreate = broken }},
		"mount point":      {change: func(e *fakeRestoreEngine, _ *fakeS3Server) { e.mounts["pgdata"] = file }, removed: true},
		"swap":             {change: func(e *fakeRestoreEngine, _ *fakeS3Server) { e.failSwap = broken }, removed: true},
		"reseal":           {change: func(e *fakeRestoreEngine, _ *fakeS3Server) { e.failReseal = broken }, removed: true},
	} {
		t.Run(name, func(t *testing.T) {
			o, f, _ := newOrchestrator(t, oneVolume(t), nil)
			if c.spec != "" {
				o.Spec = func(context.Context, string) ([]byte, error) { return []byte(c.spec), nil }
			}
			res, err := o.RunToBackup(context.Background(), stopRequest())
			if err != nil {
				t.Fatal(err)
			}
			eng := &fakeRestoreEngine{mounts: map[string]string{"pgdata": t.TempDir()}}
			if c.change != nil {
				c.change(eng, f)
			}
			_, err = restorerFor(o, eng).Restore(context.Background(), RestoreRequest{
				DeploymentID: "new", SourceDeploymentID: "app-1", Target: "b2", BackupID: res.BackupID, DataKey: pub32(7),
			}, nil)
			if err == nil {
				t.Fatal("no error")
			}
			if got := containsString(eng.order, "delete"); got != c.removed {
				t.Errorf("removed = %v, want %v (%v, %v)", got, c.removed, eng.order, err)
			}
			if eng.order[len(eng.order)-1] != "unlock" {
				t.Errorf("the lock was kept: %v", eng.order)
			}
		})
	}
}

// Only hostnames, resources and env can differ from the backup; a volume
// that is not in the backup stays empty.
func TestRestore_Overrides(t *testing.T) {
	o, _, _ := newOrchestrator(t, oneVolume(t), nil)
	o.Spec = func(context.Context, string) ([]byte, error) {
		return []byte(`{"compose":"x","deployment_id":"app-1","hostnames":["old.example.com"]}`), nil
	}
	res, err := o.RunToBackup(context.Background(), stopRequest())
	if err != nil {
		t.Fatal(err)
	}
	eng := &fakeRestoreEngine{mounts: map[string]string{"cache": t.TempDir()}}
	_, err = restorerFor(o, eng).Restore(context.Background(), RestoreRequest{
		DeploymentID: "new", SourceDeploymentID: "app-1", Target: "b2", BackupID: res.BackupID, DataKey: pub32(7),
	}, &apitypes.RestoreOverrides{Hostnames: []string{"new.example.com"}, Resources: &apitypes.Resources{}, Env: map[string]string{"A": "1"}})
	if err != nil {
		t.Fatal(err)
	}
	got := eng.skeletonReq
	if got.DeploymentID != "new" || got.Hostnames[0] != "new.example.com" || got.Resources == nil || got.Env["A"] != "1" || got.Compose != "x" {
		t.Errorf("create request = %+v", got)
	}
	if containsString(eng.order, "swap") {
		t.Errorf("a volume without data was swapped in: %v", eng.order)
	}
}

func TestClassifyIntegrity(t *testing.T) {
	plain := errors.New("no route to host")
	if got := classifyIntegrity(plain); got != plain {
		t.Errorf("another error became %v", got)
	}
	coded := apierr.NewCode(apierr.NotFound, "gone")
	if got := classifyIntegrity(coded); !errors.Is(got, error(coded)) {
		t.Errorf("a coded error became %v", got)
	}
	var ae *apierr.Error
	if got := classifyIntegrity(archive.ErrDecrypt); !errors.As(got, &ae) || ae.Code != apierr.BackupVerificationFailed {
		t.Errorf("a decryption failure became %v", got)
	}
}

func TestDepPrefix(t *testing.T) {
	for prefix, want := range map[string]string{"": "d/", "/": "d/", "/prod/": "prod/d/"} {
		if got := depPrefix(Target{Prefix: prefix}, "d"); got != want {
			t.Errorf("prefix %q = %s, want %s", prefix, got, want)
		}
	}
}

func TestPrune_FailuresAndAge(t *testing.T) {
	broken := errors.New("broken")
	var deleted []string
	r := &Retention{
		List: func(context.Context, string) ([]BackupInfo, error) {
			return []BackupInfo{bi("a", "2", time.Now().Add(-48*time.Hour)), bi("a", "1", time.Now().Add(-72*time.Hour))}, nil
		},
		Delete: func(_ context.Context, _, id string) error { deleted = append(deleted, id); return nil },
	}
	// The newest backup stays, however old it is.
	if n, err := r.Prune(context.Background(), "a", RetainParams{MaxAge: time.Hour}); err != nil || n != 1 || deleted[0] != "1" {
		t.Errorf("Prune = %d, %v; deleted %v", n, err, deleted)
	}
	r.Delete = func(context.Context, string, string) error { return broken }
	if _, err := r.Prune(context.Background(), "a", RetainParams{Keep: 1}); !errors.Is(err, broken) {
		t.Errorf("a failed deletion: %v", err)
	}
	r.List = func(context.Context, string) ([]BackupInfo, error) { return nil, broken }
	if _, err := r.Prune(context.Background(), "a", RetainParams{Keep: 1}); !errors.Is(err, broken) {
		t.Errorf("a failed list: %v", err)
	}
}

func TestSchedule_KeepsGoing(t *testing.T) {
	now := time.Date(2026, 9, 20, 3, 0, 0, 0, time.UTC)
	ran, updated := make(chan string, 10), make(chan string, 10)
	deps := []ScheduledDeployment{{DeploymentID: "bad", Schedule: "whenever"}, {DeploymentID: "fails", Schedule: "0 3 * * *"}, {DeploymentID: "works", Schedule: "0 3 * * *"}}
	var provErr error
	s := &Schedule{
		Provider: func(context.Context) ([]ScheduledDeployment, error) { return deps, provErr },
		RunOne: func(_ context.Context, dep string) (string, error) {
			ran <- dep
			if dep == "fails" {
				return "", errors.New("no space")
			}
			return "id", nil
		},
		UpdateLastBackupAt: func(_ context.Context, dep string, _ time.Time) error { updated <- dep; return nil },
		Now:                func() time.Time { return now },
	}
	s.Stop() // not started: nothing to stop
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	got := map[string]bool{<-ran: true, <-ran: true}
	if !got["fails"] || !got["works"] {
		t.Errorf("ran %v", got)
	}
	if dep := <-updated; dep != "works" {
		t.Errorf("the last backup of %s was recorded", dep)
	}
	s.Start(ctx) // already started: no second loop
	cancel()
	<-done

	// Nothing is due again at the same minute, and one that still runs is
	// not started twice.
	s.evaluate(context.Background())
	s.mu.Lock()
	s.running["works"], s.next["works"] = true, now
	s.mu.Unlock()
	s.evaluate(context.Background())
	s.fire(context.Background(), deps[2], nil, now)
	provErr = errors.New("database closed")
	s.evaluate(context.Background())
	s.inflight.Wait()
	if len(ran) != 0 {
		t.Errorf("%s ran again", <-ran)
	}
	if (&Schedule{}).now().IsZero() {
		t.Error("no default clock")
	}
}

func TestCron_BadFields(t *testing.T) {
	for _, s := range []string{"1-x * * * *", "x-1 * * * *", "* * * * x", "* * 0 * *", "5-1 * * * *"} {
		if _, err := parseCron(s); err == nil {
			t.Errorf("%q: no error", s)
		}
	}
	c, err := parseCron("0 0 30 2 *")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.nextAfter(time.Now()); !got.IsZero() {
		t.Errorf("30 February = %v", got)
	}
}
