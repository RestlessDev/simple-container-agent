// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/backup"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/seal"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// A scheduled backup runs with the settings of the stored spec and prunes
// the target down to backup.retain.
func TestBackupSchedule_RunsAndPrunes(t *testing.T) {
	a := newFlowAgent(t)
	ctx := context.Background()
	s3srv := httptest.NewServer(&flowBucket{objects: map[string][]byte{}})
	t.Cleanup(s3srv.Close)
	creds, _ := json.Marshal(backup.Credentials{AccessKeyID: "ak", SecretAccessKey: "sk"})
	sealed, err := seal.Seal(a.encPub, creds, seal.AADBackupTarget("s3"), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pathStyle := true
	if err := a.c.PutBackupTargets(ctx, apitypes.BackupTargetsRequest{Targets: map[string]apitypes.BackupTarget{
		"s3": {Endpoint: s3srv.URL, Region: "us-east-1", Bucket: "sca-backups", PathStyle: &pathStyle, SealedCredentials: &sealed},
	}}); err != nil {
		t.Fatal(err)
	}
	op, err := a.c.CreateDeployment(ctx, apitypes.DeploymentRequest{
		DeploymentID: "app", Compose: flowCompose,
		Backup: &apitypes.BackupSettings{Target: "s3", Schedule: "0 3 * * *", Retain: 1, Consistency: "stop"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if op = a.wait(t, op); op.State != apitypes.OpSucceeded {
		t.Fatalf("create = %+v", op)
	}
	if err := a.deps.st.CreateDeployment(ctx, state.Deployment{ID: "unscheduled", SpecJSON: []byte("{}"), IDMapIndex: -1}); err != nil {
		t.Fatal(err)
	}

	// Without a client's key, only the recovery key can open the backup.
	d := a.deps
	d.cfg.Backup.RecoveryPublicKey = base64.StdEncoding.EncodeToString(a.encPub)
	sch := registerBackup(apiserver.New(apiserver.Options{Clock: d.clk, Logger: d.log}), d, backupConfig{allowInsecure: true}).schedule
	if _, err := a.backup.schedule.RunOne(ctx, "app"); err == nil {
		t.Error("a backup that nobody can open: no error")
	}
	last := time.Unix(1000, 0).UTC()
	if err := sch.UpdateLastBackupAt(ctx, "app", last); err != nil {
		t.Fatal(err)
	}
	due, err := sch.Provider(ctx)
	if err != nil || len(due) != 1 || due[0].DeploymentID != "app" || due[0].Retain != 1 || !due[0].LastBackupAt.Equal(last) {
		t.Fatalf("scheduled = %+v, %v; want only app", due, err)
	}
	var newest string
	for range 2 {
		if newest, err = sch.RunOne(ctx, "app"); err != nil {
			t.Fatal(err)
		}
	}
	list, err := a.c.ListBackups(ctx, "app")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, b := range list {
		ids = append(ids, b.BackupID)
	}
	if !slices.Equal(ids, []string{newest}) {
		t.Errorf("backups = %v, want only the newest, %s", ids, newest)
	}
	if sch.Now().Location() != time.UTC {
		t.Error("schedules are in UTC")
	}

	if err := a.deps.st.CreateDeployment(ctx, state.Deployment{ID: "broken", SpecJSON: []byte("["), IDMapIndex: -1}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"unscheduled", "broken", "missing"} {
		if _, err := sch.RunOne(ctx, id); err == nil {
			t.Errorf("RunOne(%s): no error", id)
		}
	}
	s3srv.Close()
	if _, err := sch.RunOne(ctx, "app"); err == nil {
		t.Error("RunOne with the target down: no error")
	}
	if evs := countEvents(t, a.deps.st, apitypes.EventBackupCompleted); len(evs) != 2 {
		t.Errorf("backup.completed events = %d, want 2", len(evs))
	}
	if evs := countEvents(t, a.deps.st, apitypes.EventBackupFailed); len(evs) == 0 {
		t.Error("no backup.failed event")
	}
	_ = a.deps.st.Close()
	if _, err := sch.Provider(ctx); err == nil {
		t.Error("Provider on a closed database: no error")
	}
}

func TestBackupEventPublisher_WithoutABus(t *testing.T) {
	if backupEventPublisher(registerDeps{}) != nil {
		t.Error("a publisher without a bus")
	}
}

func TestBackupEngineOps(t *testing.T) {
	a := newFlowAgent(t)
	ctx := context.Background()
	op, err := a.c.CreateDeployment(ctx, apitypes.DeploymentRequest{DeploymentID: "app", Compose: flowCompose})
	if err != nil {
		t.Fatal(err)
	}
	if op = a.wait(t, op); op.State != apitypes.OpSucceeded {
		t.Fatalf("create = %+v", op)
	}
	o := backupEngineOps{st: a.deps.st, e: a.eng, ops: a.deps.ops, clk: a.deps.clk, log: a.deps.log}
	if err := o.StartWholeStack(ctx, "app"); err != nil {
		t.Errorf("starting a running stack: %v", err)
	}
	for i, want := range []bool{true, false} {
		if was, err := o.StopWholeStack(ctx, "app"); err != nil || was != want {
			t.Errorf("stop %d: was running %v, %v; want %v", i, was, err, want)
		}
	}
	if err := o.StartWholeStack(ctx, "app"); err != nil {
		t.Errorf("start: %v", err)
	}
	if _, err := o.StopWholeStack(ctx, "missing"); err == nil {
		t.Error("stopping a missing deployment: no error")
	}
	if err := o.StartWholeStack(ctx, "missing"); err == nil {
		t.Error("starting a missing deployment: no error")
	}
	if vols, err := o.VolumeReaders(ctx, "missing"); err != nil || len(vols) != 0 {
		t.Errorf("volumes of a missing deployment = %v, %v", vols, err)
	}
}

func TestBackupTargets_BadRows(t *testing.T) {
	s, _, _ := newBackupTargets(t)
	ctx := context.Background()
	put := func(key, val string) {
		t.Helper()
		if err := s.st.KVPut(ctx, key, []byte(val)); err != nil {
			t.Fatal(err)
		}
	}
	put(backupTargetKeyPrefix+"broken", "[")
	put(backupTargetKeyPrefix+"public", "{}")
	put(backupTargetKeyPrefix+"forged", `{"sealed":{"v":1}}`)
	put(backupTargetsIndexKey, `["broken","public"]`)
	if _, err := s.Get(ctx, "broken"); err == nil {
		t.Error("Get of a broken row: no error")
	}
	if all, err := s.All(ctx); err != nil || len(all) != 1 {
		t.Errorf("All = %+v, %v; want the readable one", all, err)
	}
	if c, err := s.Credentials(ctx, "public"); err != nil || c != (backup.Credentials{}) {
		t.Errorf("credentials of a target without any = %+v, %v", c, err)
	}
	for _, name := range []string{"broken", "forged"} {
		if _, err := s.Credentials(ctx, name); err == nil {
			t.Errorf("credentials of %s: no error", name)
		}
	}
	s.open = func(context.Context, apitypes.SealedValue, []byte) ([]byte, error) { return []byte("["), nil }
	if _, err := s.Credentials(ctx, "forged"); err == nil {
		t.Error("credentials that are not JSON: no error")
	}
	put(backupTargetsIndexKey, "[")
	if _, err := s.All(ctx); err == nil {
		t.Error("All with a broken index: no error")
	}
	_ = s.st.Close()
	if _, err := s.All(ctx); err == nil {
		t.Error("All on a closed database: no error")
	}
	if _, err := s.Get(ctx, "x"); err == nil {
		t.Error("Get on a closed database: no error")
	}
	if _, err := s.Credentials(ctx, "x"); err == nil {
		t.Error("Credentials on a closed database: no error")
	}
	if err := s.Put(ctx, "x", backup.Target{}, apitypes.SealedValue{}); err == nil {
		t.Error("Put on a closed database: no error")
	}
}

func TestWaitOp_FailedOperation(t *testing.T) {
	st, ctx := testutil.TempStore(t), context.Background()
	svc := &ops.Service{Store: st, Clock: sys.RealClock{}, Rand: rand.Reader}
	op, err := svc.Start(ctx, "", apitypes.OpAgentDecommission)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Fail(ctx, op.ID, errors.New("boom")); err != nil {
		t.Fatal(err)
	}
	if err := waitOp(ctx, svc, op.ID); err == nil {
		t.Error("a failed operation: no error")
	}
}
