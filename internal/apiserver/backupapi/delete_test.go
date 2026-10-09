// SPDX-License-Identifier: Apache-2.0

package backupapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/backup"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

type busyBackup struct{ fakeBackup }

func (b *busyBackup) Busy() bool { return true }

// guide §16.3: one backup at a time per agent; a second is 409
// backup_in_progress before any operation starts.
func TestBackup_SecondBackupIs409BackupInProgress(t *testing.T) {
	o := &fakeOps{}
	h := &handlers{d: Deps{Backup: &busyBackup{}, Ops: o, State: &fakeState{}, Targets: &fakeTargets{}}}
	w := doCreate(t, h, "app-1", `{"target":"b2"}`, nil)
	if w.Code != http.StatusConflict {
		t.Fatalf("status = %d, body %s", w.Code, w.Body.String())
	}
	var body apitypes.ErrorBody
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if body.Error.Code != "backup_in_progress" {
		t.Fatalf("code = %q", body.Error.Code)
	}
	if len(o.started) != 0 {
		t.Fatal("no operation may start while a backup runs")
	}
}

type fakeDeleter struct {
	mu                    sync.Mutex
	target, dep, backupID string
	done                  chan struct{}
}

func (f *fakeDeleter) DeleteBackup(ctx context.Context, target, dep, id string) (*backup.DeleteResult, error) {
	f.mu.Lock()
	f.target, f.dep, f.backupID = target, dep, id
	f.mu.Unlock()
	close(f.done)
	return &backup.DeleteResult{BackupID: id, DeploymentID: dep, Target: target, Objects: 3}, nil
}

func TestBackupDelete_GuideFormStartsOperation(t *testing.T) {
	del := &fakeDeleter{done: make(chan struct{})}
	o := &fakeOps{}
	h := &handlers{d: Deps{Ops: o, Targets: &fakeTargets{}, Deleter: del}}
	req := httptest.NewRequest(http.MethodDelete, "/v1/backups/2026-09-20T03-00-00Z?target=b2&deployment_id=app-1", nil)
	req.SetPathValue("backup_id", "2026-09-20T03-00-00Z")
	w := httptest.NewRecorder()
	h.deleteByQuery(w, req)
	if w.Code != http.StatusAccepted || w.Header().Get("Location") == "" {
		t.Fatalf("status = %d (%s), Location %q", w.Code, w.Body.String(), w.Header().Get("Location"))
	}
	select {
	case <-del.done:
	case <-time.After(2 * time.Second):
		t.Fatal("delete did not run")
	}
	del.mu.Lock()
	defer del.mu.Unlock()
	if del.target != "b2" || del.dep != "app-1" || del.backupID != "2026-09-20T03-00-00Z" {
		t.Fatalf("deleter got %q %q %q", del.target, del.dep, del.backupID)
	}
	if len(o.started) != 1 || o.started[0] != apitypes.OpBackupDelete {
		t.Fatalf("ops started = %v", o.started)
	}
}

func TestBackupDelete_Validation(t *testing.T) {
	h := &handlers{d: Deps{Ops: &fakeOps{}, Targets: &fakeTargets{}, Deleter: &fakeDeleter{done: make(chan struct{})}}}
	for _, tc := range []struct {
		url, id string
		want    int
	}{
		{"/v1/backups/2026-09-20T03-00-00Z?deployment_id=app-1", "2026-09-20T03-00-00Z", 400}, // no target
		{"/v1/backups/2026-09-20T03-00-00Z?target=b2", "2026-09-20T03-00-00Z", 400},           // no deployment
		{"/v1/backups/nope?target=b2&deployment_id=app-1", "nope", 400},                       // bad id
		{"/v1/backups/2026-09-20T03-00-00Z?target=unknown&deployment_id=app-1", "2026-09-20T03-00-00Z", 404},
	} {
		req := httptest.NewRequest(http.MethodDelete, tc.url, nil)
		req.SetPathValue("backup_id", tc.id)
		w := httptest.NewRecorder()
		h.deleteByQuery(w, req)
		if w.Code != tc.want {
			t.Fatalf("%s: status %d, want %d (%s)", tc.url, w.Code, tc.want, w.Body.String())
		}
	}
}
