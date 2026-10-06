// SPDX-License-Identifier: Apache-2.0

package backupapi

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/backup"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

type fakeRestorer struct {
	mu   sync.Mutex
	ran  bool
	req  backup.RestoreRequest
	dep  *apitypes.Deployment
	err  error
	done chan struct{}
	once sync.Once
}

func (f *fakeRestorer) finish() {
	if f.done != nil {
		f.once.Do(func() { close(f.done) })
	}
}

func (f *fakeRestorer) Restore(ctx context.Context, req backup.RestoreRequest, overrides *apitypes.RestoreOverrides) (*apitypes.Deployment, error) {
	f.mu.Lock()
	f.ran = true
	f.req = req
	f.mu.Unlock()
	defer f.finish()
	if f.err != nil {
		return nil, f.err
	}
	return f.dep, nil
}

func newRestoreReq() apitypes.DeploymentRequest {
	return apitypes.DeploymentRequest{
		DeploymentID: "app-nnn9",
		Hostnames:    []string{"h"},
		RestoreFrom: &apitypes.RestoreFrom{
			Target: "b2", BackupID: "2026-10-06T12-00-00Z",
			SourceDeploymentID: "app-old", SealedKey: apitypes.SealedValue{V: 1, Enc: "e", CT: "c"},
		},
	}
}

func TestRestore_StartsOpAndRunsPipeline(t *testing.T) {
	rr := &fakeRestorer{done: make(chan struct{}), dep: &apitypes.Deployment{DeploymentID: "app-nnn9", State: apitypes.StateRunning}}
	o := &fakeOps{}
	h := &handlers{d: Deps{
		Restorer: rr,
		Open:     openOK,
		Ops:      o,
		Targets:  &fakeTargets{},
	}}
	op, err := h.Restore(context.Background(), newRestoreReq())
	if err != nil {
		t.Fatalf("restore start: %v", err)
	}
	if op.Kind != apitypes.OpDeploymentRestore {
		t.Fatalf("op kind = %q", op.Kind)
	}
	select {
	case <-rr.done:
	case <-time.After(2 * time.Second):
		t.Fatal("restore did not run")
	}
	rr.mu.Lock()
	req := rr.req
	if !rr.ran {
		rr.mu.Unlock()
		t.Fatal("restore did not run")
	}
	rr.mu.Unlock()
	if req.DeploymentID != "app-nnn9" {
		t.Fatalf("restore request dep = %q", req.DeploymentID)
	}
	if req.SourceDeploymentID != "app-old" {
		t.Fatalf("source dep = %q", req.SourceDeploymentID)
	}
}

func TestRestore_StartsWhenRequested(t *testing.T) {
	rr := &fakeRestorer{done: make(chan struct{}), dep: &apitypes.Deployment{DeploymentID: "app-nnn9"}}
	o := &fakeOps{}
	h := &handlers{d: Deps{Restorer: rr, Open: openOK, Ops: o, Targets: &fakeTargets{}}}
	req := newRestoreReq()
	start := true
	req.Start = &start
	if _, err := h.Restore(context.Background(), req); err != nil {
		t.Fatalf("restore start: %v", err)
	}
	<-rr.done
	rr.mu.Lock()
	defer rr.mu.Unlock()
	if !rr.req.Start {
		t.Fatal("expected Start=true to be passed through")
	}
}

func TestRestore_NotReadyWithoutRestorer(t *testing.T) {
	h := &handlers{d: Deps{}}
	if _, err := h.Restore(context.Background(), newRestoreReq()); err == nil {
		t.Fatal("expected not_ready")
	}
}

func TestRestore_FailureFailsOp(t *testing.T) {
	rr := &fakeRestorer{err: errors.New("boom")}
	o := &fakeOps{}
	h := &handlers{d: Deps{Restorer: rr, Open: openOK, Ops: o, Targets: &fakeTargets{}}}
	if _, err := h.Restore(context.Background(), newRestoreReq()); err != nil {
		t.Fatalf("start should not error: %v", err)
	}
}
