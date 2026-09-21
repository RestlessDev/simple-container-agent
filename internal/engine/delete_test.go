// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// deleteAndWait runs Delete and waits for the operation.
func deleteAndWait(t *testing.T, env *testEnv, depID string, opts DeleteOptions) state.Operation {
	t.Helper()
	op, err := env.e.Delete(context.Background(), depID, opts)
	if err != nil {
		t.Fatalf("Delete: %v", err)
	}
	return waitForOpAdvancing(t, env, op.ID)
}

// resultDelete decodes the operation result as a DeleteResult.
func resultDelete(t *testing.T, op state.Operation) apitypes.DeleteResult {
	t.Helper()
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op.State)
	}
	var res apitypes.DeleteResult
	if err := json.Unmarshal(op.ResultJSON, &res); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	return res
}

// quotaReq is happyReq with volume and layer quotas so freed_bytes is
// measurable, plus a post_deploy hook so hook_runs has a row.
func quotaReq(id string, start bool) apitypes.DeploymentRequest {
	req := depReq(id, start)
	volQuota := int64(1 << 30)
	layerQuota := int64(512 << 20)
	req.Volumes = map[string]apitypes.VolumeOverlay{"pgdata": {QuotaBytes: &volQuota}}
	web := req.Services["web"]
	web.Resources = &apitypes.ServiceResources{
		MemoryBytes:     web.Resources.MemoryBytes,
		CPUMillicores:   web.Resources.CPUMillicores,
		LayerQuotaBytes: &layerQuota,
	}
	req.Services["web"] = web
	req.PostDeploy = []apitypes.PostDeployStep{{Service: "web", Script: "echo hi", OnFailure: "fail_deployment"}}
	return req
}

func TestDelete_RemovesEverything(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, quotaReq("app-1", true))
	op := deleteAndWait(t, env, "app-1", DefaultDeleteOptions())

	cs, nets, vols, secs := env.fake.Counts()
	if cs != 0 || nets != 0 || vols != 0 || secs != 0 {
		t.Fatalf("resources = %d/%d/%d/%d, want 0/0/0/0", cs, nets, vols, secs)
	}
	assertNoDeploymentRow(t, env, "app-1")
	allocs, err := env.alloc.ForDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("ForDeployment: %v", err)
	}
	if len(allocs) != 0 {
		t.Fatalf("port allocations = %d, want 0", len(allocs))
	}
	ran, err := env.st.HookRan(context.Background(), "app-1", hookKey("web", "echo hi"))
	if err != nil {
		t.Fatalf("HookRan: %v", err)
	}
	if ran {
		t.Fatalf("hook_runs row survived the delete")
	}
	if !contains(env.quota.Calls(), "release") {
		t.Fatalf("quota release not called: %v", env.quota.Calls())
	}
	if env.fw.Count() == 0 {
		t.Fatalf("firewall apply not called")
	}
	res := resultDelete(t, op)
	if res.FreedBytes != (1<<30)+(512<<20) {
		t.Fatalf("freed_bytes = %d, want 1.5 GiB", res.FreedBytes)
	}
	if res.Removed.Containers != 2 || res.Removed.Networks != 1 || res.Removed.Volumes != 1 ||
		res.Removed.Secrets != 0 || res.Removed.Images != 2 {
		t.Fatalf("removed = %+v, want 2/1/1/0/2", res.Removed)
	}
}

func TestDelete_Running(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, happyReq())
	op := deleteAndWait(t, env, "app-1", DefaultDeleteOptions())
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op.State)
	}
	// Force stop first: StopContainer before RemoveContainer.
	var seq []string
	for _, c := range env.fake.Calls() {
		if strings.HasPrefix(c, "StopContainer:") || strings.HasPrefix(c, "RemoveContainer:") {
			seq = append(seq, c)
		}
	}
	if len(seq) < 4 {
		t.Fatalf("seq = %v, want stop then remove", seq)
	}
	if !strings.HasPrefix(seq[0], "StopContainer:") || !strings.HasPrefix(seq[2], "RemoveContainer:") {
		t.Fatalf("seq = %v, want stop then remove", seq)
	}
}

func TestDelete_PurgeVolumesFalseKeepsVolumes(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, happyReq())
	op := deleteAndWait(t, env, "app-1", DeleteOptions{PurgeVolumes: false})

	cs, nets, vols, secs := env.fake.Counts()
	if cs != 0 || nets != 0 || vols != 1 || secs != 0 {
		t.Fatalf("resources = %d/%d/%d/%d, want 0/0/1/0", cs, nets, vols, secs)
	}
	assertNoDeploymentRow(t, env, "app-1")
	res := resultDelete(t, op)
	if res.Removed.Volumes != 0 {
		t.Fatalf("removed.volumes = %d, want 0", res.Removed.Volumes)
	}
	if res.Kept == nil || len(res.Kept.Volumes) != 1 || res.Kept.Volumes[0] != "pgdata" {
		t.Fatalf("kept = %+v, want [pgdata]", res.Kept)
	}
	// The volume quota project survives: Release (which drops every
	// quota of the deployment) is not called.
	if contains(env.quota.Calls(), "release") {
		t.Fatalf("quota release called with purge_volumes=false: %v", env.quota.Calls())
	}
}

func TestDelete_SecondDeleteIs404(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, happyReq())
	deleteAndWait(t, env, "app-1", DefaultDeleteOptions())
	before := len(env.fake.Calls())
	_, err := env.e.Delete(context.Background(), "app-1", DefaultDeleteOptions())
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.NotFound {
		t.Fatalf("err = %v, want not_found", err)
	}
	if len(env.fake.Calls()) != before {
		t.Fatalf("second delete made podman calls: %v", env.fake.Calls()[before:])
	}
}

func TestDelete_TombstoneDoesNotBlockRecreateOfSameID(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, happyReq())
	deleteAndWait(t, env, "app-1", DefaultDeleteOptions())
	createAndWait(t, env, happyReq())
	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	if dep.State != apitypes.StateRunning {
		t.Fatalf("deployment state = %s, want running", dep.State)
	}
}

func TestDelete_WhileCreatingIs409OperationInProgress(t *testing.T) {
	env := newTestEngine(t)
	// The create with start:true blocks in the ready-grace wait until
	// the clock advances, so the create op stays in flight.
	op, err := env.e.Create(context.Background(), happyReq())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	_, err = env.e.Delete(context.Background(), "app-1", DefaultDeleteOptions())
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.OperationInProgress {
		t.Fatalf("err = %v, want operation_in_progress", err)
	}
	if ae.Details["operation_id"] != op.ID {
		t.Fatalf("operation_id = %v, want %s", ae.Details["operation_id"], op.ID)
	}
	waitForOpAdvancing(t, env, op.ID)
}

func TestDelete_PartialFailureRetryable(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, happyReq())
	env.fake.FailOnce("RemoveVolume", errors.New("boom"))
	op := deleteAndWait(t, env, "app-1", DefaultDeleteOptions())
	if op.State != apitypes.OpFailed {
		t.Fatalf("op state = %s, want failed", op.State)
	}
	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	if dep.State != apitypes.StateDeleting {
		t.Fatalf("deployment state = %s, want deleting", dep.State)
	}
	// A second delete finishes the removal.
	op2 := deleteAndWait(t, env, "app-1", DefaultDeleteOptions())
	if op2.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op2.State)
	}
	assertNoDeploymentRow(t, env, "app-1")
	cs, nets, vols, secs := env.fake.Counts()
	if cs != 0 || nets != 0 || vols != 0 || secs != 0 {
		t.Fatalf("resources = %d/%d/%d/%d, want 0/0/0/0", cs, nets, vols, secs)
	}
}

func TestDelete_ImagesRemovedOnlyIfUnusedElsewhere(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, happyReq()) // app-1
	createAndWait(t, env, depReq("app-2", true))

	op := deleteAndWait(t, env, "app-1", DefaultDeleteOptions())
	res := resultDelete(t, op)
	if res.Removed.Images != 0 {
		t.Fatalf("removed.images = %d, want 0 (app-2 still uses them)", res.Removed.Images)
	}
	if _, err := env.fake.InspectImage(context.Background(), "ghcr.io/acme/web:1.4"); err != nil {
		t.Fatalf("web image removed while app-2 uses it: %v", err)
	}

	op2 := deleteAndWait(t, env, "app-2", DefaultDeleteOptions())
	res2 := resultDelete(t, op2)
	if res2.Removed.Images != 2 {
		t.Fatalf("removed.images = %d, want 2", res2.Removed.Images)
	}
	if _, err := env.fake.InspectImage(context.Background(), "ghcr.io/acme/web:1.4"); !errors.Is(err, podman.ErrNotFound) {
		t.Fatalf("web image still present after last user deleted: %v", err)
	}
}

func TestDelete_UnknownIdIs404(t *testing.T) {
	env := newTestEngine(t)
	_, err := env.e.Delete(context.Background(), "nope", DefaultDeleteOptions())
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.NotFound {
		t.Fatalf("err = %v, want not_found", err)
	}
}

func TestDelete_WritesTombstoneFor24h(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, happyReq())
	before := env.clk.Now()
	deleteAndWait(t, env, "app-1", DefaultDeleteOptions())

	deletedAt, err := env.st.GetTombstone(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("GetTombstone: %v", err)
	}
	if deletedAt.Before(before) || deletedAt.After(env.clk.Now()) {
		t.Fatalf("tombstone time = %s, want within [%s, %s]", deletedAt, before, env.clk.Now())
	}
	// Still inside the 24 h window.
	env.clk.Advance(23*time.Hour + 59*time.Minute)
	if _, ok := env.e.tombstoned(context.Background(), "app-1"); !ok {
		t.Fatalf("tombstone pruned before 24 h")
	}
	// Past 24 h: pruned lazily.
	env.clk.Advance(2 * time.Minute)
	if _, ok := env.e.tombstoned(context.Background(), "app-1"); ok {
		t.Fatalf("tombstone still present after 24 h")
	}
	if _, err := env.st.GetTombstone(context.Background(), "app-1"); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("tombstone row not pruned: %v", err)
	}
}
