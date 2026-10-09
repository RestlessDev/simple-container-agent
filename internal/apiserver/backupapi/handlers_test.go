// SPDX-License-Identifier: Apache-2.0

package backupapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/backup"
	"github.com/RestlessDev/simple-container-agent/internal/backup/archive"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

type fakeBackup struct {
	mu    sync.Mutex
	ran   bool
	res   *backup.BackupResult
	err   error
	depID string
}

func (f *fakeBackup) RunToBackup(ctx context.Context, req backup.BackupRequest) (*backup.BackupResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ran = true
	f.depID = req.DeploymentID
	if f.err != nil {
		return nil, f.err
	}
	return f.res, nil
}

type fakeOps struct {
	mu      sync.Mutex
	started []string
	succeed bool
	failed  bool
	failCtx context.Context
	err     error
}

func (f *fakeOps) Start(ctx context.Context, depID, kind string, steps ...string) (apitypes.Operation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = append(f.started, kind)
	if f.err != nil {
		return apitypes.Operation{}, f.err
	}
	return apitypes.Operation{ID: "op-1", Kind: kind, DeploymentID: depID, State: apitypes.OpPending}, nil
}
func (f *fakeOps) Step(ctx context.Context, id, name, st, detail string) error { return nil }
func (f *fakeOps) Succeed(ctx context.Context, id string, result any) error {
	f.mu.Lock()
	f.succeed = true
	f.mu.Unlock()
	return nil
}
func (f *fakeOps) Fail(ctx context.Context, id string, err error) error {
	f.mu.Lock()
	f.failed = true
	f.failCtx = ctx
	f.mu.Unlock()
	return nil
}

type fakeState struct{ lastSet time.Time }

func (f *fakeState) GetDeployment(ctx context.Context, id string) (state.Deployment, error) {
	return state.Deployment{ID: id}, nil
}
func (f *fakeState) SetLastBackupAt(ctx context.Context, depID string, at time.Time) error {
	f.lastSet = at
	return nil
}

type fakeTargets struct {
	got map[string]backup.Target
	put map[string]apitypes.SealedValue
	err error
}

func (f *fakeTargets) Get(ctx context.Context, name string) (backup.Target, error) {
	if f.err != nil {
		return backup.Target{}, f.err
	}
	if name == "unknown" {
		return backup.Target{}, context.Canceled
	}
	return backup.Target{Name: name, Endpoint: "https://s3", Bucket: "bkt"}, nil
}
func (f *fakeTargets) All(ctx context.Context) ([]backup.Target, error) {
	return []backup.Target{{Name: "b2", Endpoint: "https://s3", Bucket: "bkt"}}, nil
}
func (f *fakeTargets) Put(ctx context.Context, name string, t backup.Target, sealed apitypes.SealedValue) error {
	if f.put == nil {
		f.put = map[string]apitypes.SealedValue{}
	}
	f.put[name] = sealed
	return nil
}
func (f *fakeTargets) Credentials(ctx context.Context, name string) (backup.Credentials, error) {
	return backup.Credentials{AccessKeyID: "ak", SecretAccessKey: "sk"}, nil
}

func newHandlers(b *fakeBackup, o *fakeOps, tt *fakeTargets) *handlers {
	return &handlers{d: Deps{
		Backup:  b,
		Ops:     o,
		State:   &fakeState{},
		Targets: tt,
	}}
}

func doCreate(t *testing.T, h *handlers, id, body string, auth *dummyAuth) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/deployments/"+id+"/backups", strings.NewReader(body))
	req = req.WithContext(withPrincipal(req.Context(), auth))
	req.SetPathValue("id", id)
	w := httptest.NewRecorder()
	h.create(w, req)
	return w
}

// dummyAuth is a no-op principal marker so the handler doesn't need the
// real mTLS machinery; the handler itself doesn't consult roles (the
// middleware does, which we are not exercising here).
type dummyAuth struct{}

func withPrincipal(ctx context.Context, _ *dummyAuth) context.Context { return ctx }

func TestBackup_CreateRunsBackupAndReturnsOperation(t *testing.T) {
	b := &fakeBackup{res: &backup.BackupResult{BackupID: "2026-09-20T03-00-00Z", Target: "b2", Bytes: 42, Volumes: []string{"v"}}}
	o := &fakeOps{}
	tt := &fakeTargets{}
	h := newHandlers(b, o, tt)
	w := doCreate(t, h, "app-1", `{"target":"b2","consistency":"stop"}`, &dummyAuth{})
	if w.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Location"); got != "/v1/operations/op-1" {
		t.Fatalf("location: %q", got)
	}
	// The backup goroutine should have run and succeeded.
	deadline := time.Now().Add(2 * time.Second)
	for {
		b.mu.Lock()
		ran := b.ran
		b.mu.Unlock()
		if ran {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("backup never ran")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The operation is marked succeeded just after the backup finishes;
	// poll for it too (both happen in the same background goroutine).
	deadline = time.Now().Add(2 * time.Second)
	for {
		o.mu.Lock()
		succeed := o.succeed
		o.mu.Unlock()
		if succeed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("operation should be marked succeeded")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestBackup_CreateSurvivesRequestCancellation(t *testing.T) {
	// Regression: the backup op must keep running (and its terminal
	// Start/Fail writes must persist) after the HTTP request returns 202.
	// Previously the op ran on r.Context(), which is cancelled when the
	// handler returns; the work aborted with ctx.Err() and the subsequent
	// Ops.Fail with the same cancelled context never persisted, stranding
	// the operation in "pending" forever while clients polled.
	b := &fakeBackup{err: errors.New("s3 down")}
	o := &fakeOps{}
	h := newHandlers(b, o, &fakeTargets{})
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("POST", "/v1/deployments/app-1/backups",
		strings.NewReader(`{"target":"b2","consistency":"stop"}`)).WithContext(ctx)
	req.SetPathValue("id", "app-1")
	w := httptest.NewRecorder()
	h.create(w, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", w.Code, w.Body.String())
	}
	cancel() // the client view of the request is gone the moment we return
	deadline := time.Now().Add(2 * time.Second)
	for {
		o.mu.Lock()
		failed := o.failed
		failCtx := o.failCtx
		o.mu.Unlock()
		if failed {
			if failCtx != nil && failCtx.Err() != nil {
				t.Fatalf("Ops.Fail saw a cancelled context (%v); the terminal write would not persist and the op would hang in pending", failCtx.Err())
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("operation should have been marked failed after the request context was cancelled")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestBackup_CreateRejectsBadConsistency(t *testing.T) {
	h := newHandlers(&fakeBackup{res: &backup.BackupResult{}}, &fakeOps{}, &fakeTargets{})
	w := doCreate(t, h, "app-1", `{"target":"b2","consistency":"bogus"}`, &dummyAuth{})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if body.Error.Code != "invalid_request" {
		t.Fatalf("expected invalid_request, got %q", body.Error.Code)
	}
}

func TestBackup_CreateMissingTargetRejected(t *testing.T) {
	h := newHandlers(&fakeBackup{res: &backup.BackupResult{}}, &fakeOps{}, &fakeTargets{})
	w := doCreate(t, h, "app-1", `{"consistency":"stop"}`, &dummyAuth{})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestBackup_CreateUnknownTarget(t *testing.T) {
	tt := &fakeTargets{err: context.Canceled}
	h := newHandlers(&fakeBackup{res: &backup.BackupResult{}}, &fakeOps{}, tt)
	w := doCreate(t, h, "app-1", `{"target":"unknown"}`, &dummyAuth{})
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown target, got %d: %s", w.Code, w.Body.String())
	}
}

func TestBackup_CreateBackupFailureFailsOperation(t *testing.T) {
	b := &fakeBackup{err: backup.ErrBusy}
	o := &fakeOps{}
	h := newHandlers(b, o, &fakeTargets{})
	w := doCreate(t, h, "app-1", `{"target":"b2"}`, &dummyAuth{})
	if w.Code != http.StatusAccepted {
		t.Fatal("should accept the operation even though the work fails")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		o.mu.Lock()
		failed := o.failed
		o.mu.Unlock()
		if failed {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("operation should be failed")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestBackup_ListTargets(t *testing.T) {
	h := newHandlers(&fakeBackup{}, &fakeOps{}, &fakeTargets{})
	req := httptest.NewRequest(http.MethodGet, "/v1/agent/backup-targets", nil)
	w := httptest.NewRecorder()
	h.listTargets(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	var out apitypes.BackupTargetsRequest
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if _, ok := out.Targets["b2"]; !ok {
		t.Fatalf("expected b2 target in response: %s", w.Body.String())
	}
}

func TestBackup_PutTargetsNoContent(t *testing.T) {
	tt := &fakeTargets{}
	h := newHandlers(&fakeBackup{}, &fakeOps{}, tt)
	body := `{"targets":{"b2":{"endpoint":"https://s3.example","bucket":"mybucket"}}}`
	req := httptest.NewRequest(http.MethodPut, "/v1/agent/backup-targets", strings.NewReader(body))
	w := httptest.NewRecorder()
	h.putTargets(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d: %s", w.Code, w.Body.String())
	}
	if _, ok := tt.put["b2"]; !ok {
		t.Fatal("target not persisted")
	}
}

func TestBackup_PutTargetsBadName(t *testing.T) {
	h := newHandlers(&fakeBackup{}, &fakeOps{}, &fakeTargets{})
	body := `{"targets":{"bad name!":{"endpoint":"https://s3.example","bucket":"b"}}}`
	req := httptest.NewRequest(http.MethodPut, "/v1/agent/backup-targets", strings.NewReader(body))
	w := httptest.NewRecorder()
	h.putTargets(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad name, got %d", w.Code)
	}
}

// Reference types so the compiler sees the archive import used in helpers.
var _ = archive.Recipient{}

type fakeVerifier struct {
	mu  sync.Mutex
	res *backup.VerifyResult
	err error
	ran bool
}

func (f *fakeVerifier) Verify(ctx context.Context, req backup.VerifyRequest) (*backup.VerifyResult, error) {
	f.mu.Lock()
	f.ran = true
	f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return f.res, nil
}

func TestVerify_ValidatesAndSucceeds(t *testing.T) {
	v := &fakeVerifier{res: &backup.VerifyResult{OK: true, Parts: 4, Bytes: 1024}}
	o := &fakeOps{}
	h := &handlers{d: Deps{
		Verifier: v,
		Open:     openOK,
		Ops:      o,
		Targets:  &fakeTargets{},
	}}
	r := httptest.NewRequest("POST", "/v1/deployments/app-nnn1/backups/verify", strings.NewReader(
		`{"target":"b2","backup_id":"2026-10-06T12-00-00Z","sealed_key":{"v":1,"enc":"e","ct":"c"}}`,
	))
	r.SetPathValue("id", "app-nnn1")
	w := httptest.NewRecorder()
	h.verify(w, r)
	if w.Code != http.StatusAccepted {
		t.Fatalf("code=%d, want 202", w.Code)
	}
	o.mu.Lock()
	started := append([]string(nil), o.started...)
	o.mu.Unlock()
	if len(started) != 1 || started[0] != apitypes.OpBackupVerify {
		t.Fatalf("op kinds = %v", started)
	}
	// The verify runs in a background operation goroutine; poll for it.
	deadline := time.Now().Add(2 * time.Second)
	for {
		v.mu.Lock()
		ran := v.ran
		v.mu.Unlock()
		if ran {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("verify did not run")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestVerify_RejectsBadBackupIDOrTarget(t *testing.T) {
	h := &handlers{d: Deps{Verifier: &fakeVerifier{}, Open: openOK, Targets: &fakeTargets{}}}
	for _, body := range []string{
		`{"backup_id":"2026-10-06T12-00-00Z","sealed_key":{}}`, // no target
		`{"target":"b2","backup_id":"nope","sealed_key":{}}`,   // bad id
	} {
		r := httptest.NewRequest("POST", "/v1/deployments/app-nnn1/backups/verify", strings.NewReader(body))
		r.SetPathValue("id", "app-nnn1")
		w := httptest.NewRecorder()
		h.verify(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("body %q: code=%d, want 400", body, w.Code)
		}
	}
}

func TestVerify_NotReadyWithoutUnsealer(t *testing.T) {
	h := &handlers{d: Deps{}}
	r := httptest.NewRequest("POST", "/v1/deployments/app-nnn1/backups/verify", strings.NewReader(
		`{"target":"b2","backup_id":"2026-10-06T12-00-00Z","sealed_key":{}}`,
	))
	r.SetPathValue("id", "app-nnn1")
	w := httptest.NewRecorder()
	h.verify(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("code=%d, want 503", w.Code)
	}
}

// openOK unseals any value to a valid {data_key: b64 of 32 bytes}.
func openOK(sv apitypes.SealedValue, aad []byte) ([]byte, error) {
	key := make([]byte, 32)
	return []byte(`{"kid":"k","data_key":"` + base64.RawStdEncoding.EncodeToString(key) + `"}`), nil
}
