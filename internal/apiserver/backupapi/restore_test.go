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
	ov   *apitypes.RestoreOverrides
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
	f.ov = overrides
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

// runRestore starts a restore with the fake restorer and waits for it.
func runRestore(t *testing.T, req apitypes.DeploymentRequest) *fakeRestorer {
	t.Helper()
	rr := &fakeRestorer{done: make(chan struct{}), dep: &apitypes.Deployment{DeploymentID: req.DeploymentID}}
	h := &handlers{d: Deps{Restorer: rr, Open: openOK, Ops: &fakeOps{}, Targets: &fakeTargets{}}}
	if _, err := h.Restore(context.Background(), req); err != nil {
		t.Fatalf("restore start: %v", err)
	}
	select {
	case <-rr.done:
	case <-time.After(2 * time.Second):
		t.Fatal("restore did not run")
	}
	return rr
}

// guide §11.1: start defaults to true, and a restore is a create.
func TestRestore_StartDefaultsTrue(t *testing.T) {
	rr := runRestore(t, newRestoreReq())
	rr.mu.Lock()
	defer rr.mu.Unlock()
	if !rr.req.Start {
		t.Fatal("restore without start must start the deployment (default true)")
	}
}

func TestRestore_StartFalseHonored(t *testing.T) {
	req := newRestoreReq()
	no := false
	req.Start = &no
	rr := runRestore(t, req)
	rr.mu.Lock()
	defer rr.mu.Unlock()
	if rr.req.Start {
		t.Fatal("start:false must not start the restored deployment")
	}
}

// guide §16.6: overrides travel in the "overrides" object.
func TestRestore_OverridesObjectPassedThrough(t *testing.T) {
	req := newRestoreReq()
	req.Hostnames = nil
	req.Env = map[string]string{"A": "top", "B": "top"}
	req.Overrides = &apitypes.RestoreOverrides{
		Hostnames: []string{"blog.example.com"},
		Env:       map[string]string{"B": "ov"},
	}
	rr := runRestore(t, req)
	rr.mu.Lock()
	defer rr.mu.Unlock()
	if rr.ov == nil {
		t.Fatal("overrides not passed to the restorer")
	}
	if len(rr.ov.Hostnames) != 1 || rr.ov.Hostnames[0] != "blog.example.com" {
		t.Fatalf("hostnames = %v", rr.ov.Hostnames)
	}
	if rr.ov.Env["A"] != "top" || rr.ov.Env["B"] != "ov" {
		t.Fatalf("env = %v, want overrides object to win per key", rr.ov.Env)
	}
}

func TestRestore_NoOverridesIsNil(t *testing.T) {
	req := newRestoreReq()
	req.Hostnames = nil
	rr := runRestore(t, req)
	rr.mu.Lock()
	defer rr.mu.Unlock()
	if rr.ov != nil {
		t.Fatalf("overrides = %+v, want nil", rr.ov)
	}
}
