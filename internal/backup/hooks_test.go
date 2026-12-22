// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/backup/archive"
)

// recHooks records hook phases and the moment volumes were read.
type recHooks struct {
	mu      sync.Mutex
	events  []string
	preErr  error
	postErr error
}

func (h *recHooks) RunBackupHooks(_ context.Context, depID, phase string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.events = append(h.events, phase)
	if phase == HookPre {
		return h.preErr
	}
	return h.postErr
}

func (h *recHooks) log(s string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.events = append(h.events, s)
}

func hookDeployment(h *recHooks) *fakeDeployment {
	return &fakeDeployment{vols: []VolumeReader{{
		Name: "v", Open: func(ctx context.Context) (io.ReadCloser, error) {
			h.log("read")
			return io.NopCloser(strings.NewReader("x")), nil
		},
	}}}
}

func hookReq() BackupRequest {
	return BackupRequest{DeploymentID: "app", Target: "b2", Consistency: ConsistencyHooks,
		Recipients: []archive.Recipient{{KeyID: "k", Pub: pub32(1)}}}
}

func TestBackup_HooksRunAroundVolumeReads(t *testing.T) {
	h := &recHooks{}
	o, _, _ := newOrchestrator(t, hookDeployment(h), nil)
	o.Hooks = h
	res, err := o.RunToBackup(context.Background(), hookReq())
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	if got := strings.Join(h.events, ","); got != "pre,read,post" {
		t.Fatalf("order = %s, want pre,read,post", got)
	}
	if res.Restarted || len(res.HookWarnings) != 0 {
		t.Fatalf("result = %+v (hooks never stop the stack)", res)
	}
}

func TestBackup_PreHookFailureAbortsAndStillRunsPost(t *testing.T) {
	h := &recHooks{preErr: errors.New("db: pg_dump exited 1")}
	o, _, _ := newOrchestrator(t, hookDeployment(h), nil)
	o.Hooks = h
	_, err := o.RunToBackup(context.Background(), hookReq())
	if err == nil || !strings.Contains(err.Error(), "pre hook failed") {
		t.Fatalf("err = %v", err)
	}
	if got := strings.Join(h.events, ","); got != "pre,post" {
		t.Fatalf("order = %s, want pre,post (no volume read)", got)
	}
}

func TestBackup_PostHookFailureIsAWarning(t *testing.T) {
	h := &recHooks{postErr: errors.New("db: unlock exited 2")}
	o, _, _ := newOrchestrator(t, hookDeployment(h), nil)
	o.Hooks = h
	res, err := o.RunToBackup(context.Background(), hookReq())
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	if len(res.HookWarnings) != 1 || !strings.Contains(res.HookWarnings[0], "unlock") {
		t.Fatalf("warnings = %v", res.HookWarnings)
	}
}
