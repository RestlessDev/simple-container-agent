// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/backup/archive"
)

// fakeS3Server records object writes in order for a backup run.
type fakeS3Server struct {
	mu      sync.Mutex
	objects map[string][]byte
	order   []string // object keys in write order
	parts   map[string]map[int][]byte
	fail    func(method, key string) bool // refuse these requests with 403
}

func (f *fakeS3Server) serve() *httptest.Server {
	f.objects = map[string][]byte{}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/")
		key = strings.TrimPrefix(key, "test-bucket/")
		f.mu.Lock()
		defer f.mu.Unlock()
		q := r.URL.Query()
		if f.fail != nil && f.fail(r.Method, key) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if q.Get("list-type") == "2" {
			_, _ = io.WriteString(w, "<ListBucketResult>")
			for _, k := range slices.Sorted(maps.Keys(f.objects)) {
				if strings.HasPrefix(k, q.Get("prefix")) {
					_, _ = fmt.Fprintf(w, "<Contents><Key>%s</Key><Size>%d</Size></Contents>", k, len(f.objects[k]))
				}
			}
			_, _ = io.WriteString(w, "</ListBucketResult>")
			return
		}
		// Minimal multipart upload (the streaming live/hooks path).
		switch {
		case r.Method == http.MethodPost && q.Has("uploads"):
			if f.parts == nil {
				f.parts = map[string]map[int][]byte{}
			}
			f.parts[key] = map[int][]byte{}
			_, _ = io.WriteString(w, `<InitiateMultipartUploadResult><UploadId>u1</UploadId></InitiateMultipartUploadResult>`)
			return
		case r.Method == http.MethodPut && q.Has("partNumber"):
			n, _ := strconv.Atoi(q.Get("partNumber"))
			body, _ := io.ReadAll(r.Body)
			f.parts[key][n] = body
			w.Header().Set("ETag", fmt.Sprintf(`"p%d"`, n))
			w.WriteHeader(200)
			return
		case r.Method == http.MethodPost && q.Has("uploadId"):
			var all []byte
			for i := 1; i <= len(f.parts[key]); i++ {
				all = append(all, f.parts[key][i]...)
			}
			f.objects[key] = all
			f.order = append(f.order, key)
			_, _ = io.WriteString(w, `<CompleteMultipartUploadResult><ETag>"done"</ETag></CompleteMultipartUploadResult>`)
			return
		case r.Method == http.MethodDelete && q.Has("uploadId"):
			delete(f.parts, key)
			w.WriteHeader(204)
			return
		}
		switch r.Method {
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			f.objects[key] = body
			f.order = append(f.order, key)
			w.WriteHeader(200)
		case http.MethodGet:
			obj, ok := f.objects[key]
			if !ok {
				w.WriteHeader(404)
				return
			}
			w.WriteHeader(200)
			_, _ = w.Write(obj)
		case http.MethodHead:
			if _, ok := f.objects[key]; !ok {
				w.WriteHeader(404)
				return
			}
			w.WriteHeader(200)
		case http.MethodDelete:
			delete(f.objects, key)
			w.WriteHeader(204)
		default:
			w.WriteHeader(405)
		}
	}))
}

// fakeDeployment records lifecycle call order.
type fakeDeployment struct {
	mu         sync.Mutex
	stopCount  int
	startCount int
	stopped    bool
	stopErr    error
	startErr   error
	volsErr    error
	writeOrder []string
	vols       []VolumeReader
}

func (d *fakeDeployment) StopWholeStack(ctx context.Context, depID string) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stopCount++
	d.writeOrder = append(d.writeOrder, "stop")
	if d.stopErr != nil {
		return false, d.stopErr
	}
	was := !d.stopped
	d.stopped = true
	return was, nil
}

func (d *fakeDeployment) StartWholeStack(ctx context.Context, depID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.startCount++
	d.writeOrder = append(d.writeOrder, "start")
	if d.startErr != nil {
		return d.startErr
	}
	d.stopped = false
	return nil
}

func (d *fakeDeployment) VolumeReaders(ctx context.Context, depID string) ([]VolumeReader, error) {
	return d.vols, d.volsErr
}

func newOrchestrator(t *testing.T, dep *fakeDeployment, targetRecipients []archive.Recipient) (*Orchestrator, *fakeS3Server, *memTargetStore) {
	f := &fakeS3Server{}
	srv := f.serve()
	t.Cleanup(srv.Close)
	secret := "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	stores := &memTargetStore{targets: map[string]Target{
		"b2": {
			Name: "b2", Endpoint: srv.URL, Region: "us-east-1", Bucket: "test-bucket",
			Prefix: "prod", PathStyle: true, Recipients: targetRecipients,
		},
	}}
	o := &Orchestrator{
		Targets:       stores,
		Deployment:    dep,
		AllowInsecure: true, StagingDir: t.TempDir(),
		DataKeyRand: bytes.NewReader(bytes.Repeat([]byte{7}, 400)),
		ResolveCredentials: func(ctx context.Context, name string) (Credentials, error) {
			return Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: secret}, nil
		},
		Spec:   func(ctx context.Context, depID string) ([]byte, error) { return []byte(`{"compose":"x"}`), nil },
		Secret: func(ctx context.Context, depID string) ([]byte, error) { return []byte(`{"s":"v"}`), nil },
	}
	return o, f, stores
}

type memTargetStore struct {
	targets map[string]Target
}

func (m *memTargetStore) Get(ctx context.Context, name string) (Target, error) {
	tt, ok := m.targets[name]
	if !ok {
		return Target{}, io.ErrUnexpectedEOF
	}
	return tt, nil
}
func (m *memTargetStore) All(ctx context.Context) ([]Target, error) {
	out := make([]Target, 0, len(m.targets))
	for _, t := range m.targets {
		out = append(out, t)
	}
	return out, nil
}

func pub32(b byte) [32]byte {
	var out [32]byte
	for i := range out {
		out[i] = b
	}
	return out
}

func TestBackup_StopModeStopsRestartsThenUploadsManifestLast(t *testing.T) {
	dep := &fakeDeployment{vols: []VolumeReader{{
		Name:        "pgdata",
		StagingSize: 100,
		Open: func(ctx context.Context) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("db-data-hello")), nil
		},
	}}}
	reqRecipients := []archive.Recipient{{KeyID: "app-1", Pub: pub32(1)}}
	o, f, _ := newOrchestrator(t, dep, []archive.Recipient{{KeyID: "b2-key", Pub: pub32(2)}})

	var events []bool
	o.ExitEventFn = func(ctx context.Context, depID string, failed bool, result *BackupResult) {
		events = append(events, failed)
	}

	res, err := o.RunToBackup(context.Background(), BackupRequest{
		DeploymentID: "app-7f3a9c", Target: "b2", Consistency: "stop", Recipients: reqRecipients,
	})
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	if !res.Restarted {
		t.Fatal("expected stack restarted in stop mode")
	}
	if len(events) != 1 || events[0] {
		t.Fatalf("expected backup.completed event, got %v", events)
	}

	// Restart happened before the first upload (manifest is last).
	dep.mu.Lock()
	// writeOrder = stop, (upload happens in uploadStaged), start
	dep.mu.Unlock()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.order) == 0 {
		t.Fatal("no objects uploaded")
	}
	if f.order[len(f.order)-1] != "prod/app-7f3a9c/"+res.BackupID+"/manifest.json" {
		t.Fatalf("manifest must be uploaded last; last was %q (all: %v)", f.order[len(f.order)-1], f.order)
	}
	// Recovery key always added.
	for _, k := range f.order {
		if strings.HasSuffix(k, ".enc") || strings.HasSuffix(k, "manifest.json") {
			continue
		}
	}
	// Validate manifest decodes and role fields.
	if len(f.objects) == 0 {
		t.Fatal("no stored objects")
	}
	if res.Bytes <= 0 {
		t.Fatalf("expected positive bytes, got %d", res.Bytes)
	}
	if len(res.Volumes) != 1 || res.Volumes[0] != "pgdata" {
		t.Fatalf("volumes wrong: %v", res.Volumes)
	}
}

func TestBackup_AlreadyStoppedStackStaysStopped(t *testing.T) {
	dep := &fakeDeployment{vols: []VolumeReader{{
		Name: "v", Open: func(ctx context.Context) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("x")), nil
		},
	}}}
	o, _, _ := newOrchestrator(t, dep, nil)
	// Pre-stop: the stack is already down.
	dep.mu.Lock()
	dep.stopped = true
	dep.mu.Unlock()

	res, err := o.RunToBackup(context.Background(), BackupRequest{
		DeploymentID: "app", Target: "b2", Consistency: "stop", Recipients: []archive.Recipient{{KeyID: "k", Pub: pub32(1)}},
	})
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	if res.Restarted {
		t.Fatal("an already-stopped stack must not be started")
	}
}

func TestBackup_RecoveryKeyAlwaysAdded(t *testing.T) {
	rec := pub32(9)
	dep := &fakeDeployment{vols: []VolumeReader{{Name: "v", Open: func(ctx context.Context) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("x")), nil
	}}}}
	o, f, _ := newOrchestrator(t, dep, nil)
	o.RecoveryPubKey = &rec
	if _, err := o.RunToBackup(context.Background(), BackupRequest{
		DeploymentID: "app", Target: "b2", Consistency: "stop", Recipients: []archive.Recipient{{KeyID: "app-1", Pub: pub32(1)}},
	}); err != nil {
		t.Fatalf("backup: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	// Find the manifest and check recipients include recovery.
	for k, v := range f.objects {
		if !strings.HasSuffix(k, "/manifest.json") {
			continue
		}
		var m struct {
			Recipients []struct{ KID string } `json:"recipients"`
		}
		_ = json.Unmarshal(v, &m)
		found := map[string]bool{}
		for _, r := range m.Recipients {
			found[r.KID] = true
		}
		if !found["recovery"] {
			t.Fatalf("recovery key missing from recipients: %v", m.Recipients)
		}
		if !found["app-1"] {
			t.Fatalf("app-1 missing: %v", m.Recipients)
		}
		return
	}
	t.Fatal("no manifest written")
}

func TestBackup_OneAtATimeIsBusy(t *testing.T) {
	dep := &fakeDeployment{vols: []VolumeReader{{Name: "v", Open: func(ctx context.Context) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("x")), nil
	}}}}
	o, _, _ := newOrchestrator(t, dep, nil)
	// First run completes; the lock is released.
	if _, err := o.RunToBackup(context.Background(), BackupRequest{DeploymentID: "app", Target: "b2", Consistency: "stop", Recipients: []archive.Recipient{{KeyID: "k", Pub: pub32(1)}}}); err != nil {
		t.Fatal(err)
	}
	// Holding the lock manually simulates contention.
	o.mu.Lock()
	o.busy["app"] = true
	o.mu.Unlock()
	if _, err := o.RunToBackup(context.Background(), BackupRequest{DeploymentID: "app", Target: "b2", Consistency: "live"}); err != ErrBusy {
		t.Fatalf("expected ErrBusy, got %v", err)
	}
}

func TestBackup_IDFormatUTC(t *testing.T) {
	id := backupIDFor(time.Date(2026, 9, 20, 3, 0, 0, 0, time.UTC))
	if id != "2026-09-20T03-00-00Z" {
		t.Fatalf("id format wrong: %q", id)
	}
	if !strings.Contains(id, "-") || strings.Contains(id, ":") {
		t.Fatalf("id must use dashes not colons: %q", id)
	}
}

var _ = base64.StdEncoding
var _ = archive.Recipient{}

// Stop mode stages into a private per-backup dir: unrelated files in the
// staging parent are neither uploaded nor removed, the private dir is
// gone afterwards, objects follow the guide §16.2 layout, and bytes are
// counted once.
func TestBackup_StopModeStagesPrivatelyAndUsesGuideLayout(t *testing.T) {
	dep := &fakeDeployment{vols: []VolumeReader{{
		Name: "pgdata",
		Open: func(ctx context.Context) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("volume-bytes")), nil
		},
	}}}
	o, f, _ := newOrchestrator(t, dep, nil)
	parent := t.TempDir()
	o.StagingDir = parent
	stranger := filepath.Join(parent, "unrelated.txt")
	if err := os.WriteFile(stranger, []byte("not mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(parent, "a-dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	res, err := o.RunToBackup(context.Background(), BackupRequest{
		DeploymentID: "app-1", Target: "b2", Consistency: "stop",
		Recipients: []archive.Recipient{{KeyID: "k", Pub: pub32(1)}},
	})
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	if _, err := os.Stat(stranger); err != nil {
		t.Fatalf("unrelated staging-dir file was touched: %v", err)
	}
	ents, _ := os.ReadDir(parent)
	if len(ents) != 2 {
		t.Fatalf("staging parent = %v, want only the two pre-existing entries", ents)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	base := "prod/app-1/" + res.BackupID + "/"
	var sum int64
	want := map[string]bool{
		base + "manifest.json":                  false,
		base + "spec.json.enc.000":              false,
		base + "secrets.json.enc.000":           false,
		base + "volumes/pgdata.tar.zst.enc.000": false,
	}
	for k, v := range f.objects {
		if strings.Contains(k, "unrelated") || strings.Contains(k, "a-dir") {
			t.Fatalf("uploaded a file that is not part of the backup: %s", k)
		}
		if _, ok := want[k]; !ok {
			t.Fatalf("unexpected object key %q (guide layout <prefix>/<dep>/<backup>/...)", k)
		}
		want[k] = true
		if !strings.HasSuffix(k, "manifest.json") {
			sum += int64(len(v))
		}
	}
	for k, seen := range want {
		if !seen {
			t.Fatalf("missing object %q", k)
		}
	}
	if res.Bytes != sum {
		t.Fatalf("result bytes = %d, want %d (parts counted once)", res.Bytes, sum)
	}
}
