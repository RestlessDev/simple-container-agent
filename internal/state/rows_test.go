// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

// t0 is the time the clock of newTestStore starts at.
var t0 = time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantDiff(t *testing.T, got, want any) {
	t.Helper()
	if d := cmp.Diff(want, got); d != "" {
		t.Fatalf("mismatch (-want +got):\n%s", d)
	}
}

func TestIdentity_SetGetReplaceDelete(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	if _, ok, err := s.GetIdentity(ctx); err != nil || ok {
		t.Fatalf("unregistered: ok=%v err=%v", ok, err)
	}
	id := Identity{
		AgentID: "agt_1", CPURL: "https://cp.example", CPKeys: []CPKey{{ID: "k1", Ed25519: "AAAA", Role: "admin"}},
		TLSClientSPKI: []string{"spki"}, TunnelIP: "10.90.0.2", OverlayCIDR: "10.90.0.0/16", TunnelMode: "host",
		MachineID: "m1", CloudInstanceID: "i-1", RegisteredAt: t0,
	}
	must(t, s.SetIdentity(ctx, id))
	id.AgentID, id.CPKeys = "agt_2", append(id.CPKeys, CPKey{ID: "k2", Ed25519: "BBBB", Role: "read"})
	must(t, s.SetIdentity(ctx, id))
	got, ok, err := s.GetIdentity(ctx)
	if err != nil || !ok {
		t.Fatalf("registered: ok=%v err=%v", ok, err)
	}
	wantDiff(t, got, id)
	must(t, s.DeleteIdentity(ctx))
	must(t, s.DeleteIdentity(ctx)) // a missing row is not an error
	if _, ok, _ := s.GetIdentity(ctx); ok {
		t.Fatal("identity survived DeleteIdentity")
	}
}

func TestIdentity_CorruptRowIsAnError(t *testing.T) {
	for _, col := range []string{"cp_keys_json", "tls_client_spki_json", "registered_at"} {
		t.Run(col, func(t *testing.T) {
			s, ctx := newTestStore(t), context.Background()
			must(t, s.SetIdentity(ctx, Identity{AgentID: "a", RegisteredAt: t0}))
			if _, err := s.db.ExecContext(ctx, `UPDATE identity SET `+col+` = '{'`); err != nil {
				t.Fatal(err)
			}
			if _, ok, err := s.GetIdentity(ctx); err == nil || ok {
				t.Fatalf("ok=%v err=%v, want an error", ok, err)
			}
		})
	}
}

func TestOperations_Lifecycle(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	clk := s.clk.(*sys.FakeClock)
	must(t, s.CreateOperation(ctx, Operation{ID: "op1", DeploymentID: "d1", Kind: "create", State: "running"}))
	clk.Advance(time.Minute)
	must(t, s.CreateOperation(ctx, Operation{ID: "op2", DeploymentID: "d2", Kind: "delete", State: "running"}))

	got, err := s.GetOperation(ctx, "op1")
	must(t, err)
	wantDiff(t, got, Operation{
		ID: "op1", DeploymentID: "d1", Kind: "create", State: "running",
		ProgressJSON: []byte("[]"), ResultJSON: []byte("null"), ErrorJSON: []byte("null"),
		CreatedAt: t0, UpdatedAt: t0,
	})

	must(t, s.UpdateOperation(ctx, "op1", func(op *Operation) error {
		op.State, op.ResultJSON = "succeeded", []byte(`{"ok":true}`)
		return nil
	}))
	got, err = s.GetOperation(ctx, "op1")
	must(t, err)
	if got.State != "succeeded" || string(got.ResultJSON) != `{"ok":true}` || !got.UpdatedAt.Equal(t0.Add(time.Minute)) {
		t.Fatalf("after update: %+v", got)
	}

	// An error from the callback leaves the row alone.
	abort := errors.New("abort")
	if err := s.UpdateOperation(ctx, "op2", func(op *Operation) error { op.State = "failed"; return abort }); !errors.Is(err, abort) {
		t.Fatalf("err = %v, want abort", err)
	}
	if got, _ := s.GetOperation(ctx, "op2"); got.State != "running" {
		t.Fatalf("aborted update was stored: %+v", got)
	}
	if err := s.UpdateOperation(ctx, "nope", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown op: %v", err)
	}

	ids := func(depID string) (out []string) {
		ops, err := s.ListOperations(ctx, depID)
		must(t, err)
		for _, op := range ops {
			out = append(out, op.ID)
		}
		return out
	}
	wantDiff(t, ids(""), []string{"op2", "op1"}) // newest first
	wantDiff(t, ids("d1"), []string{"op1"})

	// Only finished operations are pruned, however old the others are.
	n, err := s.PruneFinishedOperations(ctx, t0.Add(time.Hour))
	must(t, err)
	if n != 1 {
		t.Fatalf("pruned %d, want 1", n)
	}
	wantDiff(t, ids(""), []string{"op2"})
}

func TestHookRuns(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	newTestDeployment(t, s, "d1")
	ran := func() (viaStore, viaTx bool) {
		viaStore, err := s.HookRan(ctx, "d1", "h")
		must(t, err)
		must(t, s.WithTx(ctx, func(tx *Tx) (err error) { viaTx, err = tx.HookRan(ctx, "d1", "h"); return err }))
		return viaStore, viaTx
	}
	if a, b := ran(); a || b {
		t.Fatal("hook ran before it was recorded")
	}
	must(t, s.RecordHookRun(ctx, "d1", "h"))
	must(t, s.RecordHookRun(ctx, "d1", "h")) // refresh
	if a, b := ran(); !a || !b {
		t.Fatalf("recorded hook: store=%v tx=%v", a, b)
	}
	must(t, s.DeleteHookRuns(ctx, "d1"))
	if a, b := ran(); a || b {
		t.Fatal("hook run survived DeleteHookRuns")
	}
}

func TestCrashlooping(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	newTestDeployment(t, s, "d1")
	if _, ok, err := s.CrashloopingAt(ctx, "d1"); ok || err != nil {
		t.Fatalf("unmarked: ok=%v err=%v", ok, err)
	}
	must(t, s.MarkCrashlooping(ctx, "d1", t0))
	must(t, s.MarkCrashlooping(ctx, "d1", t0.Add(time.Hour)))
	at, ok, err := s.CrashloopingAt(ctx, "d1")
	if err != nil || !ok || !at.Equal(t0.Add(time.Hour)) {
		t.Fatalf("marked: at=%v ok=%v err=%v", at, ok, err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE restart_history SET crashlooping_at = 'x'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CrashloopingAt(ctx, "d1"); err == nil {
		t.Fatal("a corrupt time was accepted")
	}
	must(t, s.ClearCrashlooping(ctx, "d1"))
	if _, ok, _ := s.CrashloopingAt(ctx, "d1"); ok {
		t.Fatal("mark survived ClearCrashlooping")
	}
}

func TestRevisions_KeepsNewestThree(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	newTestDeployment(t, s, "d1")
	for rev := 1; rev <= 4; rev++ {
		must(t, s.SaveRevision(ctx, "d1", rev, nil, "h"))
	}
	must(t, s.SaveRevision(ctx, "d1", 4, []byte(`{"v":4}`), "h4")) // replaces
	have := func() (out []int) {
		for rev := 1; rev <= 4; rev++ {
			_, err := s.GetRevision(ctx, "d1", rev)
			if err == nil {
				out = append(out, rev)
			} else if !errors.Is(err, ErrNotFound) {
				t.Fatal(err)
			}
		}
		return out
	}
	wantDiff(t, have(), []int{2, 3, 4})
	got, err := s.GetRevision(ctx, "d1", 4)
	must(t, err)
	wantDiff(t, got, Deployment{ID: "d1", Revision: 4, SpecJSON: []byte(`{"v":4}`), SpecHash: "h4", CreatedAt: t0})
	must(t, s.DeleteRevisionsAfter(ctx, "d1", 2))
	wantDiff(t, have(), []int{2})
}

func TestSecrets(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	newTestDeployment(t, s, "d1")
	newTestDeployment(t, s, "d2")
	must(t, s.PutSecret(ctx, "d1", "b", []byte("1")))
	must(t, s.PutSecret(ctx, "d1", "a", []byte("2")))
	must(t, s.PutSecret(ctx, "d1", "b", []byte("3")))
	must(t, s.PutSecret(ctx, "d2", "c", []byte("4")))
	got, err := s.GetSecret(ctx, "d1", "b")
	must(t, err)
	wantDiff(t, string(got), "3")
	names, err := s.ListSecrets(ctx, "d1")
	must(t, err)
	wantDiff(t, names, []string{"a", "b"})
	must(t, s.DeleteSecrets(ctx, "d1"))
	if _, err := s.GetSecret(ctx, "d1", "b"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	if _, err := s.GetSecret(ctx, "d2", "c"); err != nil {
		t.Fatalf("another deployment's secret was deleted: %v", err)
	}
}

func TestServices(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	newTestDeployment(t, s, "d1")
	web := Service{
		DeploymentID: "d1", Name: "web", ContainerID: "c1", ImageRef: "nginx", ImageDigest: "sha256:1",
		SpecHash: "h", State: "running", RestartCount: 2,
	}
	must(t, s.UpsertService(ctx, web))
	must(t, s.UpsertService(ctx, Service{DeploymentID: "d1", Name: "db", State: "created"}))
	must(t, s.UpdateServiceState(ctx, "d1", "web", "exited", true))
	web.State, web.Down = "exited", true
	list := func() []Service {
		got, err := s.ListServices(ctx, "d1")
		must(t, err)
		return got
	}
	wantDiff(t, list(), []Service{{DeploymentID: "d1", Name: "db", State: "created"}, web})
	// An upsert is a new container, so it is no longer down.
	web.State = "running"
	must(t, s.UpsertService(ctx, web))
	must(t, s.DeleteService(ctx, "d1", "db"))
	web.Down = false
	wantDiff(t, list(), []Service{web})
}

func TestVolumes(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	newTestDeployment(t, s, "d1")
	must(t, s.UpsertVolume(ctx, VolumeRow{DeploymentID: "d1", Name: "data", QuotaBytes: 1, ProjectID: 7}))
	must(t, s.UpsertVolume(ctx, VolumeRow{DeploymentID: "d1", Name: "data", QuotaBytes: 2, ProjectID: 7}))
	must(t, s.UpsertVolume(ctx, VolumeRow{DeploymentID: "d1", Name: "cache"}))
	must(t, s.DeleteVolume(ctx, "d1", "cache"))
	got, err := s.ListVolumes(ctx, "d1")
	must(t, err)
	wantDiff(t, got, []VolumeRow{{DeploymentID: "d1", Name: "data", QuotaBytes: 2, ProjectID: 7}})
}

func TestTombstones(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	must(t, s.PutTombstone(ctx, "old", t0))
	must(t, s.PutTombstone(ctx, "new", t0.Add(time.Hour)))
	must(t, s.PutTombstone(ctx, "gone", t0.Add(time.Hour)))
	if err := s.PutTombstone(ctx, "old", t0); !errors.Is(err, ErrConflict) {
		t.Fatalf("second tombstone: %v, want ErrConflict", err)
	}
	at, err := s.GetTombstone(ctx, "new")
	must(t, err)
	if !at.Equal(t0.Add(time.Hour)) {
		t.Fatalf("deleted at %v", at)
	}
	must(t, s.DeleteTombstone(ctx, "gone"))
	n, err := s.PruneTombstones(ctx, t0.Add(time.Minute))
	must(t, err)
	if n != 1 {
		t.Fatalf("pruned %d, want 1", n)
	}
	for id, want := range map[string]error{"old": ErrNotFound, "gone": ErrNotFound, "new": nil} {
		if _, err := s.GetTombstone(ctx, id); !errors.Is(err, want) {
			t.Errorf("%s: err = %v, want %v", id, err, want)
		}
	}
}

func TestWebhookConfigAndCursor(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	if _, ok, err := s.GetWebhookConfig(ctx); ok || err != nil {
		t.Fatalf("unset config: ok=%v err=%v", ok, err)
	}
	if seq, err := s.GetWebhookCursor(ctx); seq != 0 || err != nil {
		t.Fatalf("unset cursor: %d %v", seq, err)
	}
	must(t, s.SetWebhookConfig(ctx, WebhookConfig{URL: "https://old.example", Events: []string{"*"}}))
	want := WebhookConfig{URL: "https://cp.example/hook", Events: []string{"backup.completed"}}
	must(t, s.SetWebhookConfig(ctx, want))
	got, ok, err := s.GetWebhookConfig(ctx)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	wantDiff(t, got, want)
	must(t, s.SetWebhookCursor(ctx, 5))
	must(t, s.SetWebhookCursor(ctx, 9))
	if seq, err := s.GetWebhookCursor(ctx); seq != 9 || err != nil {
		t.Fatalf("cursor = %d %v, want 9", seq, err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE webhook_config SET events = '{'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.GetWebhookConfig(ctx); err == nil {
		t.Fatal("a corrupt event list was accepted")
	}
}

func TestPorts_ListAllAndInUse(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	newTestDeployment(t, s, "d1")
	newTestDeployment(t, s, "d2")
	must(t, s.UpsertPort(ctx, PortRow{DeploymentID: "d1", Service: "web", ContainerPort: 80, Protocol: "tcp", HostPort: 20002, Kind: "http"}))
	must(t, s.UpsertPort(ctx, PortRow{DeploymentID: "d2", Service: "web", ContainerPort: 80, Protocol: "tcp", HostPort: 20001, Kind: "http"}))
	all, err := s.ListAllPorts(ctx)
	must(t, err)
	if len(all) != 2 || all[0].HostPort != 20001 || all[1].HostPort != 20002 || string(all[0].GroupsJSON) != `["default"]` {
		t.Fatalf("all ports: %+v", all)
	}
	for port, want := range map[int]bool{20001: true, 20003: false} {
		if got, err := s.PortInUse(ctx, port); err != nil || got != want {
			t.Errorf("PortInUse(%d) = %v, %v; want %v", port, got, err, want)
		}
	}
}

func TestEvents_PruneByAge(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	for _, age := range []time.Duration{0, time.Hour} {
		if _, err := s.AppendEvent(ctx, Event{TS: t0.Add(age), Type: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	must(t, s.PruneEventsOlderThan(ctx, t0.Add(time.Minute)))
	got, err := s.EventsSince(ctx, 0, 10)
	must(t, err)
	if len(got) != 1 || !got[0].TS.Equal(t0.Add(time.Hour)) {
		t.Fatalf("left: %+v", got)
	}
}

func TestHostMetricBuckets(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	for _, ts := range []int64{120, 60, 65, 185} {
		must(t, s.AppendHostMetric(ctx, HostMetric{TSUnix: ts, Resolution: 5, SampleJSON: []byte(`{}`)}))
	}
	got, err := s.HostMetricBuckets(ctx, 5, 179)
	must(t, err)
	wantDiff(t, got, []int64{60, 120})
}

// A minute row has the time of its first raw row. Deleting old raw rows
// must leave it alone, or the 7 days of minute rows shrink to 24 hours.
func TestHostMetrics_DeleteKeepsOtherResolution(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	for _, res := range []int{5, 60} {
		must(t, s.AppendHostMetric(ctx, HostMetric{TSUnix: 60, Resolution: res, SampleJSON: []byte(`{}`)}))
	}
	n, err := s.DeleteHostMetricsOlderThan(ctx, 5, 100, 10)
	must(t, err)
	rows, _, err := s.RangeHostMetrics(ctx, 60, 0, 100, 10, 0)
	must(t, err)
	if n != 1 || len(rows) != 1 {
		t.Fatalf("deleted %d rows, %d minute rows left; want 1 and 1", n, len(rows))
	}
}

// storeCalls is every typed method that reads or writes, with the table it
// needs.
func storeCalls(s *Store) map[string]struct {
	table string
	call  func(context.Context) error
} {
	type c = struct {
		table string
		call  func(context.Context) error
	}
	return map[string]c{
		"AppendDeploymentMetric": {"deployment_metrics", func(ctx context.Context) error { return s.AppendDeploymentMetric(ctx, DeploymentMetric{}) }},
		"RangeDeploymentMetrics": {"deployment_metrics", func(ctx context.Context) error {
			_, _, err := s.RangeDeploymentMetrics(ctx, "d", 5, 0, 1, 1, 0)
			return err
		}},
		"DeploymentMetricBuckets": {"deployment_metrics", func(ctx context.Context) error { _, err := s.DeploymentMetricBuckets(ctx, 5, 1); return err }},
		"DeleteDeploymentMetricsOlderThan": {"deployment_metrics", func(ctx context.Context) error {
			_, err := s.DeleteDeploymentMetricsOlderThan(ctx, 5, 1, 1)
			return err
		}},
		"DeleteDeploymentMetrics": {"deployment_metrics", func(ctx context.Context) error { return s.DeleteDeploymentMetrics(ctx, "d") }},
		"LatestDeploymentMetrics": {"deployment_metrics", func(ctx context.Context) error { _, err := s.LatestDeploymentMetrics(ctx); return err }},
		"CreateDeployment":        {"deployments", func(ctx context.Context) error { return s.CreateDeployment(ctx, Deployment{ID: "d", IDMapIndex: -1}) }},
		"GetDeployment":           {"deployments", func(ctx context.Context) error { _, err := s.GetDeployment(ctx, "d"); return err }},
		"GrowIDMap":               {"deployments", func(ctx context.Context) error { return s.GrowIDMap(ctx, "d", 2) }},
		"ListDeployments":         {"deployments", func(ctx context.Context) error { _, err := s.ListDeployments(ctx, DeploymentFilter{}); return err }},
		"UpdateDeployment":        {"deployments", func(ctx context.Context) error { return s.UpdateDeployment(ctx, "d", func(*Deployment) {}) }},
		"DeleteDeployment":        {"deployments", func(ctx context.Context) error { return s.DeleteDeployment(ctx, "d") }},
		"ImagesOfOthers":          {"deployments", func(ctx context.Context) error { _, err := s.ImagesOfOthers(ctx, "d"); return err }},
		"AppendEvent":             {"events", func(ctx context.Context) error { _, err := s.AppendEvent(ctx, Event{}); return err }},
		"EventsSince":             {"events", func(ctx context.Context) error { _, err := s.EventsSince(ctx, 0, 1); return err }},
		"PruneEvents":             {"events", func(ctx context.Context) error { return s.PruneEvents(ctx, 1) }},
		"PruneEventsOlderThan":    {"events", func(ctx context.Context) error { return s.PruneEventsOlderThan(ctx, t0) }},
		"RecordHookRun":           {"hook_runs", func(ctx context.Context) error { return s.RecordHookRun(ctx, "d", "h") }},
		"HookRan":                 {"hook_runs", func(ctx context.Context) error { _, err := s.HookRan(ctx, "d", "h"); return err }},
		"Tx.HookRan": {"hook_runs", func(ctx context.Context) error {
			return s.WithTx(ctx, func(tx *Tx) error { _, err := tx.HookRan(ctx, "d", "h"); return err })
		}},
		"DeleteHookRuns":                   {"hook_runs", func(ctx context.Context) error { return s.DeleteHookRuns(ctx, "d") }},
		"AppendHostMetric":                 {"host_metrics", func(ctx context.Context) error { return s.AppendHostMetric(ctx, HostMetric{}) }},
		"RangeHostMetrics":                 {"host_metrics", func(ctx context.Context) error { _, _, err := s.RangeHostMetrics(ctx, 5, 0, 1, 1, 0); return err }},
		"HostMetricBuckets":                {"host_metrics", func(ctx context.Context) error { _, err := s.HostMetricBuckets(ctx, 5, 1); return err }},
		"DeleteHostMetricsOlderThan":       {"host_metrics", func(ctx context.Context) error { _, err := s.DeleteHostMetricsOlderThan(ctx, 5, 1, 1); return err }},
		"IdempotencyGet":                   {"idempotency", func(ctx context.Context) error { _, _, err := s.IdempotencyGet(ctx, "k"); return err }},
		"IdempotencyPut":                   {"idempotency", func(ctx context.Context) error { return s.IdempotencyPut(ctx, IdemRecord{}) }},
		"IdempotencyPrune":                 {"idempotency", func(ctx context.Context) error { _, err := s.IdempotencyPrune(ctx, t0); return err }},
		"GetIdentity":                      {"identity", func(ctx context.Context) error { _, _, err := s.GetIdentity(ctx); return err }},
		"SetIdentity":                      {"identity", func(ctx context.Context) error { return s.SetIdentity(ctx, Identity{}) }},
		"DeleteIdentity":                   {"identity", func(ctx context.Context) error { return s.DeleteIdentity(ctx) }},
		"KVGet":                            {"kv", func(ctx context.Context) error { _, err := s.KVGet(ctx, "k"); return err }},
		"KVPut":                            {"kv", func(ctx context.Context) error { return s.KVPut(ctx, "k", nil) }},
		"KVDelete":                         {"kv", func(ctx context.Context) error { return s.KVDelete(ctx, "k") }},
		"CreateOperation":                  {"operations", func(ctx context.Context) error { return s.CreateOperation(ctx, Operation{}) }},
		"GetOperation":                     {"operations", func(ctx context.Context) error { _, err := s.GetOperation(ctx, "o"); return err }},
		"UpdateOperation":                  {"operations", func(ctx context.Context) error { return s.UpdateOperation(ctx, "o", nil) }},
		"ListOperations":                   {"operations", func(ctx context.Context) error { _, err := s.ListOperations(ctx, ""); return err }},
		"PruneFinishedOperations":          {"operations", func(ctx context.Context) error { _, err := s.PruneFinishedOperations(ctx, t0); return err }},
		"OutboxAdd":                        {"outbox", func(ctx context.Context) error { return s.OutboxAdd(ctx, "u", nil, t0) }},
		"OutboxDue":                        {"outbox", func(ctx context.Context) error { _, err := s.OutboxDue(ctx, t0, 1); return err }},
		"OutboxMarkAttempt":                {"outbox", func(ctx context.Context) error { return s.OutboxMarkAttempt(ctx, 1, t0) }},
		"OutboxDelete":                     {"outbox", func(ctx context.Context) error { return s.OutboxDelete(ctx, 1) }},
		"ListPortAllocations":              {"port_allocations", func(ctx context.Context) error { _, err := s.ListPortAllocations(ctx, "d"); return err }},
		"ListAllPortAllocations":           {"port_allocations", func(ctx context.Context) error { _, err := s.ListAllPortAllocations(ctx); return err }},
		"InsertPortAllocation":             {"port_allocations", func(ctx context.Context) error { return s.InsertPortAllocation(ctx, PortAllocation{}) }},
		"DeletePortAllocations":            {"port_allocations", func(ctx context.Context) error { return s.DeletePortAllocations(ctx, "d") }},
		"DeletePortAllocationKeys":         {"port_allocations", func(ctx context.Context) error { return s.DeletePortAllocationKeys(ctx, "d", []PortAllocationKey{{}}) }},
		"UpsertPort":                       {"ports", func(ctx context.Context) error { return s.UpsertPort(ctx, PortRow{}) }},
		"ListPorts":                        {"ports", func(ctx context.Context) error { _, err := s.ListPorts(ctx, "d"); return err }},
		"ListAllPorts":                     {"ports", func(ctx context.Context) error { _, err := s.ListAllPorts(ctx); return err }},
		"PortInUse":                        {"ports", func(ctx context.Context) error { _, err := s.PortInUse(ctx, 1); return err }},
		"GetQuotaProject":                  {"quota_projects", func(ctx context.Context) error { _, _, err := s.GetQuotaProject(ctx, "d", "r"); return err }},
		"AllocateQuotaProject":             {"quota_projects", func(ctx context.Context) error { return s.AllocateQuotaProject(ctx, 1, "d", "r") }},
		"ListQuotaProjectIDs":              {"quota_projects", func(ctx context.Context) error { _, err := s.ListQuotaProjectIDs(ctx); return err }},
		"ListQuotaProjectsForDeployment":   {"quota_projects", func(ctx context.Context) error { _, err := s.ListQuotaProjectsForDeployment(ctx, "d"); return err }},
		"DeleteQuotaProjectsForDeployment": {"quota_projects", func(ctx context.Context) error { return s.DeleteQuotaProjectsForDeployment(ctx, "d") }},
		"CrashloopingAt":                   {"restart_history", func(ctx context.Context) error { _, _, err := s.CrashloopingAt(ctx, "d"); return err }},
		"MarkCrashlooping":                 {"restart_history", func(ctx context.Context) error { return s.MarkCrashlooping(ctx, "d", t0) }},
		"ClearCrashlooping":                {"restart_history", func(ctx context.Context) error { return s.ClearCrashlooping(ctx, "d") }},
		"SaveRevision":                     {"deployment_revisions", func(ctx context.Context) error { return s.SaveRevision(ctx, "d", 1, nil, "") }},
		"GetRevision":                      {"deployment_revisions", func(ctx context.Context) error { _, err := s.GetRevision(ctx, "d", 1); return err }},
		"DeleteRevisionsAfter":             {"deployment_revisions", func(ctx context.Context) error { return s.DeleteRevisionsAfter(ctx, "d", 1) }},
		"PutSecret":                        {"secrets", func(ctx context.Context) error { return s.PutSecret(ctx, "d", "n", nil) }},
		"GetSecret":                        {"secrets", func(ctx context.Context) error { _, err := s.GetSecret(ctx, "d", "n"); return err }},
		"ListSecrets":                      {"secrets", func(ctx context.Context) error { _, err := s.ListSecrets(ctx, "d"); return err }},
		"DeleteSecrets":                    {"secrets", func(ctx context.Context) error { return s.DeleteSecrets(ctx, "d") }},
		"UpsertService":                    {"services", func(ctx context.Context) error { return s.UpsertService(ctx, Service{}) }},
		"ListServices":                     {"services", func(ctx context.Context) error { _, err := s.ListServices(ctx, "d"); return err }},
		"DeleteService":                    {"services", func(ctx context.Context) error { return s.DeleteService(ctx, "d", "n") }},
		"UpdateServiceState":               {"services", func(ctx context.Context) error { return s.UpdateServiceState(ctx, "d", "n", "", false) }},
		"PutTombstone":                     {"tombstones", func(ctx context.Context) error { return s.PutTombstone(ctx, "d", t0) }},
		"GetTombstone":                     {"tombstones", func(ctx context.Context) error { _, err := s.GetTombstone(ctx, "d"); return err }},
		"DeleteTombstone":                  {"tombstones", func(ctx context.Context) error { return s.DeleteTombstone(ctx, "d") }},
		"PruneTombstones":                  {"tombstones", func(ctx context.Context) error { _, err := s.PruneTombstones(ctx, t0); return err }},
		"UpsertVolume":                     {"volumes", func(ctx context.Context) error { return s.UpsertVolume(ctx, VolumeRow{}) }},
		"ListVolumes":                      {"volumes", func(ctx context.Context) error { _, err := s.ListVolumes(ctx, "d"); return err }},
		"DeleteVolume":                     {"volumes", func(ctx context.Context) error { return s.DeleteVolume(ctx, "d", "n") }},
		"GetWebhookConfig":                 {"webhook_config", func(ctx context.Context) error { _, _, err := s.GetWebhookConfig(ctx); return err }},
		"SetWebhookConfig":                 {"webhook_config", func(ctx context.Context) error { return s.SetWebhookConfig(ctx, WebhookConfig{}) }},
		"GetWebhookCursor":                 {"webhook_cursor", func(ctx context.Context) error { _, err := s.GetWebhookCursor(ctx); return err }},
		"SetWebhookCursor":                 {"webhook_cursor", func(ctx context.Context) error { return s.SetWebhookCursor(ctx, 1) }},
	}
}

// A failing query must reach the caller as itself, not as "not found" or
// as an empty result: callers act on those.
func TestStore_QueryErrorsAreReported(t *testing.T) {
	s, ctx := newTestStore(t), context.Background()
	calls := storeCalls(s)
	if _, err := s.db.ExecContext(ctx, `PRAGMA foreign_keys = 0`); err != nil {
		t.Fatal(err)
	}
	var dropped []string
	for _, c := range calls {
		if !slices.Contains(dropped, c.table) {
			dropped = append(dropped, c.table)
			if _, err := s.db.ExecContext(ctx, `DROP TABLE `+c.table); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, c := range calls {
		err := c.call(ctx)
		if err == nil || !strings.Contains(err.Error(), "no such table") {
			t.Errorf("%s: err = %v, want the query error", name, err)
		}
	}
}

func TestStore_CanceledContext(t *testing.T) {
	s := newTestStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for name, c := range storeCalls(s) {
		if err := c.call(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: err = %v, want context.Canceled", name, err)
		}
	}
}

func TestOpen_Errors(t *testing.T) {
	ctx, clk := context.Background(), sys.NewFakeClock(t0)
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	must(t, os.WriteFile(file, []byte("this is not a database, and longer than its header is"), 0o600))
	must(t, os.MkdirAll(filepath.Join(dir, "locked.db.lock"), 0o700))
	for name, path := range map[string]string{
		"parent is a file": filepath.Join(file, "state.db"),
		"path is a dir":    dir,
		"lock is a dir":    filepath.Join(dir, "locked.db"),
		"not a database":   file,
	} {
		if s, err := Open(ctx, path, clk); err == nil {
			_ = s.Close()
			t.Errorf("%s: Open succeeded", name)
		}
	}
}

func TestMigrate_BrokenDatabase(t *testing.T) {
	for name, setup := range map[string]string{
		"table already there":     `CREATE TABLE kv (x)`,
		"wrong migrations table":  `CREATE TABLE schema_migrations (x)`,
		"unreadable version":      `CREATE TABLE schema_migrations (version, applied_at); INSERT INTO schema_migrations VALUES ('x', '')`,
		"cannot record migration": `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT CHECK (applied_at = ''))`,
	} {
		t.Run(name, func(t *testing.T) {
			ctx, path := context.Background(), filepath.Join(t.TempDir(), "state.db")
			db, err := sql.Open("sqlite", "file:"+path)
			must(t, err)
			_, err = db.ExecContext(ctx, setup)
			must(t, err)
			must(t, db.Close())
			if s, err := Open(ctx, path, sys.NewFakeClock(t0)); err == nil {
				_ = s.Close()
				t.Fatal("Open succeeded")
			}
			// The failed run left nothing half-applied.
			db, err = sql.Open("sqlite", "file:"+path)
			must(t, err)
			defer func() { _ = db.Close() }()
			var n int
			must(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE name = 'deployments'`).Scan(&n))
			if n != 0 {
				t.Fatal("a failed migration run was not rolled back")
			}
		})
	}
}
