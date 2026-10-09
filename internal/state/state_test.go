// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

// newTestStore opens a store in a temp dir with a fake clock. State tests
// use this internal helper (not testutil.TempStore) to avoid an import
// cycle.
func newTestStore(t *testing.T) *Store {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "state.db"), clk)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestOpen_CreatesFileWith0600(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "state.db")
	s, err := Open(context.Background(), path, sys.NewFakeClock(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("db file mode = %o, want 600", perm)
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("parent dir mode = %o, want 700", perm)
	}
}

func TestOpen_IsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	clk := sys.NewFakeClock(time.Now())
	s1, err := Open(context.Background(), path, clk)
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.KVPut(context.Background(), "k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	_ = s1.Close()

	s2, err := Open(context.Background(), path, clk)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	got, err := s2.KVGet(context.Background(), "k")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "v" {
		t.Fatalf("value = %q, want v (reopen must not wipe data)", got)
	}
}

func TestOpen_ConcurrentFirstBoot(t *testing.T) {
	// Two processes (the systemd service and `scagent doctor`, or two
	// CLI boots) race a fresh db on first install. Both must come up
	// without a migration error: BEGIN IMMEDIATE serializes them.
	path := filepath.Join(t.TempDir(), "state.db")
	clk := sys.NewFakeClock(time.Now())
	const n = 4
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			s, err := Open(context.Background(), path, clk)
			if err != nil {
				errs <- err
				return
			}
			_ = s.Close()
			errs <- nil
		}()
	}
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent first-boot Open: %v", err)
		}
	}
	// The winner's migration run must be the only one recorded.
	s, err := Open(context.Background(), path, clk)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ms, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		var cnt int
		if err := s.db.QueryRowContext(context.Background(),
			`SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, m.version).Scan(&cnt); err != nil {
			t.Fatalf("query migration %d: %v", m.version, err)
		}
		if cnt != 1 {
			t.Fatalf("migration %d recorded %d times on concurrent first boot, want 1", m.version, cnt)
		}
	}
}

func TestMigrations_AppliedInOrderAndRecorded(t *testing.T) {
	ms, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) == 0 {
		t.Fatal("no migrations found")
	}
	for i, m := range ms {
		if i > 0 && m.version <= ms[i-1].version {
			t.Fatalf("migrations not in version order: %d after %d", m.version, ms[i-1].version)
		}
	}
	s := newTestStore(t)
	// schema_migrations must record every embedded migration.
	rows, err := s.db.QueryContext(context.Background(), `SELECT version FROM schema_migrations ORDER BY version`)
	if err != nil {
		t.Fatal(err)
	}
	var got []int
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			_ = rows.Close()
			t.Fatal(err)
		}
		got = append(got, v)
	}
	_ = rows.Close()
	if len(got) != len(ms) {
		t.Fatalf("recorded %d migrations, want %d", len(got), len(ms))
	}
	for i := range ms {
		if got[i] != ms[i].version {
			t.Fatalf("recorded version %d, want %d", got[i], ms[i].version)
		}
	}
}

func TestKV_RoundTrip(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.KVPut(ctx, "a", []byte("1")); err != nil {
		t.Fatal(err)
	}
	if err := s.KVPut(ctx, "b", []byte("2")); err != nil {
		t.Fatal(err)
	}
	got, err := s.KVGet(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "1" {
		t.Fatalf("a = %q, want 1", got)
	}
	// Upsert overwrites.
	if err := s.KVPut(ctx, "a", []byte("3")); err != nil {
		t.Fatal(err)
	}
	got, _ = s.KVGet(ctx, "a")
	if string(got) != "3" {
		t.Fatalf("a = %q, want 3 after upsert", got)
	}
	if err := s.KVDelete(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.KVGet(ctx, "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("KVGet after delete = %v, want ErrNotFound", err)
	}
}

func TestKV_NotFound(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.KVGet(context.Background(), "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestDeployment_CRUD(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	d := Deployment{ID: "dep-1", State: "creating", Desired: "running", SpecJSON: []byte(`{"x":1}`), SpecHash: "h1", IDMapIndex: -1}
	if err := s.CreateDeployment(ctx, d); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetDeployment(ctx, "dep-1")
	if err != nil {
		t.Fatal(err)
	}
	if got.State != "creating" || got.Desired != "running" || string(got.SpecJSON) != `{"x":1}` || got.SpecHash != "h1" {
		t.Fatalf("got %+v", got)
	}
	if got.CreatedAt.IsZero() || got.UpdatedAt.IsZero() {
		t.Fatalf("timestamps not set: %+v", got)
	}
	if err := s.UpdateDeployment(ctx, "dep-1", func(d *Deployment) { d.State = "running" }); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetDeployment(ctx, "dep-1")
	if got.State != "running" {
		t.Fatalf("state = %q, want running", got.State)
	}
	all, err := s.ListDeployments(ctx, DeploymentFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].ID != "dep-1" {
		t.Fatalf("list = %+v", all)
	}
	running, err := s.ListDeployments(ctx, DeploymentFilter{State: "running"})
	if err != nil {
		t.Fatal(err)
	}
	if len(running) != 1 {
		t.Fatalf("running filter = %d, want 1", len(running))
	}
	stopped, _ := s.ListDeployments(ctx, DeploymentFilter{State: "stopped"})
	if len(stopped) != 0 {
		t.Fatalf("stopped filter = %d, want 0", len(stopped))
	}
	if _, err := s.GetDeployment(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetDeployment(nope) = %v, want ErrNotFound", err)
	}
}

func TestDeployment_IDMapIndexAllocatesLowestFree(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for _, id := range []string{"a", "b", "c"} {
		if err := s.CreateDeployment(ctx, Deployment{ID: id, State: "running", Desired: "running", IDMapIndex: -1}); err != nil {
			t.Fatal(err)
		}
	}
	idx := map[string]int{}
	for _, id := range []string{"a", "b", "c"} {
		d, _ := s.GetDeployment(ctx, id)
		idx[id] = d.IDMapIndex
	}
	if idx["a"] != 0 || idx["b"] != 1 || idx["c"] != 2 {
		t.Fatalf("indexes = %v, want a=0 b=1 c=2", idx)
	}
	if err := s.DeleteDeployment(ctx, "b"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateDeployment(ctx, Deployment{ID: "d", State: "running", Desired: "running", IDMapIndex: -1}); err != nil {
		t.Fatal(err)
	}
	d, _ := s.GetDeployment(ctx, "d")
	if d.IDMapIndex != 1 {
		t.Fatalf("reused index = %d, want 1 (lowest free)", d.IDMapIndex)
	}
}

func TestDeployment_DeleteCascadesAndWritesTombstone(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.CreateDeployment(ctx, Deployment{ID: "dep-1", State: "running", Desired: "running", IDMapIndex: -1}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertService(ctx, Service{DeploymentID: "dep-1", Name: "web", ImageRef: "img"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertPort(ctx, PortRow{DeploymentID: "dep-1", Service: "web", ContainerPort: 80, Protocol: "tcp", HostPort: 20000, Kind: "public"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertVolume(ctx, VolumeRow{DeploymentID: "dep-1", Name: "data", QuotaBytes: 100}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutSecret(ctx, "dep-1", "pw", []byte("cipher")); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteDeployment(ctx, "dep-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetDeployment(ctx, "dep-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deployment still present: %v", err)
	}
	if svcs, _ := s.ListServices(ctx, "dep-1"); len(svcs) != 0 {
		t.Fatalf("services not cascaded: %+v", svcs)
	}
	if ports, _ := s.ListPorts(ctx, "dep-1"); len(ports) != 0 {
		t.Fatalf("ports not cascaded: %+v", ports)
	}
	if vols, _ := s.ListVolumes(ctx, "dep-1"); len(vols) != 0 {
		t.Fatalf("volumes not cascaded: %+v", vols)
	}
	if names, _ := s.ListSecrets(ctx, "dep-1"); len(names) != 0 {
		t.Fatalf("secrets not cascaded: %+v", names)
	}
	var tombstone string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM tombstones WHERE id = 'dep-1'`).Scan(&tombstone)
	if err != nil || tombstone != "dep-1" {
		t.Fatalf("tombstone missing: %v", err)
	}
	if err := s.DeleteDeployment(ctx, "dep-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete = %v, want ErrNotFound", err)
	}
}

func TestPort_HostPortUnique(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.CreateDeployment(ctx, Deployment{ID: "dep-1", State: "running", Desired: "running", IDMapIndex: -1}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateDeployment(ctx, Deployment{ID: "dep-2", State: "running", Desired: "running", IDMapIndex: -1}); err != nil {
		t.Fatal(err)
	}
	p := PortRow{DeploymentID: "dep-1", Service: "web", ContainerPort: 80, Protocol: "tcp", HostPort: 20000, Kind: "public"}
	if err := s.UpsertPort(ctx, p); err != nil {
		t.Fatal(err)
	}
	p2 := PortRow{DeploymentID: "dep-2", Service: "web", ContainerPort: 80, Protocol: "tcp", HostPort: 20000, Kind: "public"}
	if err := s.UpsertPort(ctx, p2); !errors.Is(err, ErrConflict) {
		t.Fatalf("second insert with same host port = %v, want ErrConflict", err)
	}
	inUse, err := s.PortInUse(ctx, 20000)
	if err != nil {
		t.Fatal(err)
	}
	if !inUse {
		t.Fatal("PortInUse(20000) = false, want true")
	}
	inUse, _ = s.PortInUse(ctx, 20001)
	if inUse {
		t.Fatal("PortInUse(20001) = true, want false")
	}
	// Same deployment, same host port, different container port: also conflict.
	p3 := PortRow{DeploymentID: "dep-1", Service: "web", ContainerPort: 81, Protocol: "tcp", HostPort: 20000, Kind: "public"}
	if err := s.UpsertPort(ctx, p3); !errors.Is(err, ErrConflict) {
		t.Fatalf("host port reuse across rows = %v, want ErrConflict", err)
	}
}

func TestQuotaProject_AllocateListDelete(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.AllocateQuotaProject(ctx, 10000, "dep-1", "/var/lib/scagent/volumes/scagent-dep-1-data/_data"); err != nil {
		t.Fatal(err)
	}
	if err := s.AllocateQuotaProject(ctx, 10001, "dep-1", "/var/lib/scagent/volumes/scagent-dep-1-logs/_data"); err != nil {
		t.Fatal(err)
	}
	if err := s.AllocateQuotaProject(ctx, 10002, "dep-2", "/var/lib/scagent/volumes/scagent-dep-2-data/_data"); err != nil {
		t.Fatal(err)
	}
	// Reusing a project id conflicts.
	if err := s.AllocateQuotaProject(ctx, 10000, "dep-3", "/x"); !errors.Is(err, ErrConflict) {
		t.Fatalf("reused project id = %v, want ErrConflict", err)
	}
	// Reusing the (deployment, resource) key conflicts too.
	if err := s.AllocateQuotaProject(ctx, 10003, "dep-1", "/var/lib/scagent/volumes/scagent-dep-1-data/_data"); !errors.Is(err, ErrConflict) {
		t.Fatalf("reused resource key = %v, want ErrConflict", err)
	}
	ids, err := s.ListQuotaProjectIDs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := []int{10000, 10001, 10002}; !slices.Equal(ids, want) {
		t.Fatalf("ListQuotaProjectIDs = %v, want %v", ids, want)
	}
	projects, err := s.ListQuotaProjectsForDeployment(ctx, "dep-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(projects) != 2 || projects[0].ProjectID != 10000 || projects[1].ProjectID != 10001 {
		t.Fatalf("ListQuotaProjectsForDeployment = %+v, want dep-1's two projects", projects)
	}
	if id, found, err := s.GetQuotaProject(ctx, "dep-1", "/var/lib/scagent/volumes/scagent-dep-1-data/_data"); err != nil || !found || id != 10000 {
		t.Fatalf("GetQuotaProject = %d, %v, %v; want 10000, true, nil", id, found, err)
	}
	if _, found, err := s.GetQuotaProject(ctx, "dep-9", "/x"); err != nil || found {
		t.Fatalf("GetQuotaProject(missing) = %v, %v; want false, nil", found, err)
	}
	if err := s.DeleteQuotaProjectsForDeployment(ctx, "dep-1"); err != nil {
		t.Fatal(err)
	}
	ids, err = s.ListQuotaProjectIDs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := []int{10002}; !slices.Equal(ids, want) {
		t.Fatalf("after delete ListQuotaProjectIDs = %v, want %v", ids, want)
	}
}

func TestWithTx_RollsBackOnError(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	err := s.WithTx(ctx, func(tx *Tx) error {
		if err := tx.KVPut(ctx, "k", []byte("v")); err != nil {
			return err
		}
		return errors.New("boom")
	})
	if err == nil {
		t.Fatal("WithTx returned nil, want error")
	}
	if _, err := s.KVGet(ctx, "k"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("key present after rollback: %v", err)
	}
}

func TestWithTx_RollsBackOnPanicAndRepanics(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	defer func() {
		if recover() == nil {
			t.Fatal("panic was not re-raised")
		}
		if _, err := s.KVGet(ctx, "k"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("key present after panic rollback: %v", err)
		}
	}()
	_ = s.WithTx(ctx, func(tx *Tx) error {
		if err := tx.KVPut(ctx, "k", []byte("v")); err != nil {
			return err
		}
		panic("boom")
	})
}

func TestUpdateDeployment_Atomic(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.CreateDeployment(ctx, Deployment{ID: "dep-1", State: "creating", Desired: "running", IDMapIndex: -1}); err != nil {
		t.Fatal(err)
	}
	err := s.WithTx(ctx, func(tx *Tx) error {
		if err := tx.UpdateDeployment(ctx, "dep-1", func(d *Deployment) { d.State = "running" }); err != nil {
			return err
		}
		return errors.New("abort")
	})
	if err == nil {
		t.Fatal("expected error")
	}
	d, _ := s.GetDeployment(ctx, "dep-1")
	if d.State != "creating" {
		t.Fatalf("state = %q, want creating (update rolled back)", d.State)
	}
}

func TestIdempotency_PruneRemovesOld(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "state.db"), clk)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx := context.Background()
	if err := s.IdempotencyPut(ctx, IdemRecord{Key: "old", Method: "POST", Path: "/x", RequestHash: "h", Status: 200, Response: []byte("r")}); err != nil {
		t.Fatal(err)
	}
	clk.Advance(2 * time.Hour)
	if err := s.IdempotencyPut(ctx, IdemRecord{Key: "new", Method: "POST", Path: "/x", RequestHash: "h", Status: 200, Response: []byte("r")}); err != nil {
		t.Fatal(err)
	}
	clk.Advance(1 * time.Hour)
	n, err := s.IdempotencyPrune(ctx, clk.Now().Add(-1*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("pruned %d, want 1", n)
	}
	if _, ok, _ := s.IdempotencyGet(ctx, "old"); ok {
		t.Fatal("old record still present")
	}
	if _, ok, _ := s.IdempotencyGet(ctx, "new"); !ok {
		t.Fatal("new record pruned")
	}
}

func TestEvents_SeqMonotonicAndSince(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	seq1, err := s.AppendEvent(ctx, Event{Type: "deployment.created", DeploymentID: "dep-1", DataJSON: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	seq2, err := s.AppendEvent(ctx, Event{Type: "deployment.updated", DeploymentID: "dep-1"})
	if err != nil {
		t.Fatal(err)
	}
	if seq2 <= seq1 {
		t.Fatalf("seq2 (%d) must be > seq1 (%d)", seq2, seq1)
	}
	es, err := s.EventsSince(ctx, seq1, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 1 || es[0].Seq != seq2 || es[0].Type != "deployment.updated" {
		t.Fatalf("events since %d = %+v", seq1, es)
	}
	es, _ = s.EventsSince(ctx, 0, 1)
	if len(es) != 1 || es[0].Seq != seq1 {
		t.Fatalf("limit 1 = %+v", es)
	}
	if err := s.PruneEvents(ctx, 1); err != nil {
		t.Fatal(err)
	}
	es, _ = s.EventsSince(ctx, 0, 10)
	if len(es) != 1 || es[0].Seq != seq2 {
		t.Fatalf("after prune = %+v, want only seq %d", es, seq2)
	}
}

func TestOutbox_DueOrdering(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "state.db"), clk)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx := context.Background()
	now := clk.Now()
	if err := s.OutboxAdd(ctx, "https://a", []byte("1"), now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.OutboxAdd(ctx, "https://b", []byte("2"), now.Add(1*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.OutboxAdd(ctx, "https://c", []byte("3"), now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	due, err := s.OutboxDue(ctx, now.Add(2*time.Minute), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(due) != 2 {
		t.Fatalf("due = %d, want 2", len(due))
	}
	if due[0].URL != "https://b" || due[1].URL != "https://c" {
		t.Fatalf("due order = %s, %s; want b, c", due[0].URL, due[1].URL)
	}
	if err := s.OutboxMarkAttempt(ctx, due[0].ID, now.Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	due, _ = s.OutboxDue(ctx, now.Add(2*time.Minute), 10)
	if len(due) != 1 || due[0].URL != "https://c" {
		t.Fatalf("after mark = %+v", due)
	}
	if err := s.OutboxDelete(ctx, due[0].ID); err != nil {
		t.Fatal(err)
	}
	due, _ = s.OutboxDue(ctx, now.Add(2*time.Minute), 10)
	if len(due) != 0 {
		t.Fatalf("after delete = %+v", due)
	}
}

func TestNoConcurrentBusy(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	const n = 50
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			// #nosec G115 -- deliberate byte truncation of the loop index.
			errs <- s.KVPut(ctx, "k", []byte{byte(i)})
		}(i)
	}
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent write %d: %v", i, err)
		}
	}
}

func TestWithTx_StoreMethodInsideCallbackDeadlocks(t *testing.T) {
	s := newTestStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := s.WithTx(ctx, func(tx *Tx) error {
		// Calling a *Store method here would need the single connection
		// held by this transaction; it must time out, not hang forever.
		_, err := s.KVGet(ctx, "k")
		return err
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
}

func TestClose_ThenUseReturnsError(t *testing.T) {
	s := newTestStore(t)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.KVPut(context.Background(), "k", []byte("v")); err == nil {
		t.Fatal("use after Close should error")
	}
}
