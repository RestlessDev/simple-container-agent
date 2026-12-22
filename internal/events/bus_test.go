// SPDX-License-Identifier: Apache-2.0

package events

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func newTestBus(t *testing.T) (*Bus, *sys.FakeClock) {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	return NewBus(testutil.TempStore(t), clk), clk
}

func ev(n int) Event {
	return Event{Type: "test.event", DeploymentID: "app-1", Data: json.RawMessage(`{"n":` + itoa(n) + `}`)}
}

func TestBus_SequenceMonotonicAcrossRestart(t *testing.T) {
	ctx := context.Background()
	path := t.TempDir() + "/state.db"
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st, err := state.Open(ctx, path, clk)
	if err != nil {
		t.Fatal(err)
	}
	b := NewBus(st, clk)
	b.Publish(ev(1))
	b.Publish(ev(2))
	_ = st.Close()

	st2, err := state.Open(ctx, path, clk)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st2.Close() }()
	b2 := NewBus(st2, clk)
	b2.Publish(ev(3))
	ch, err := b2.Subscribe(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	var seqs []int64
	for e := range ch {
		seqs = append(seqs, e.Seq)
		if len(seqs) == 3 {
			break
		}
	}
	if len(seqs) != 3 || seqs[0] != 1 || seqs[1] != 2 || seqs[2] != 3 {
		t.Fatalf("seqs = %v, want [1 2 3] (monotonic across restart)", seqs)
	}
}

func TestBus_SubscriberGetsBacklogThenLive(t *testing.T) {
	b, _ := newTestBus(t)
	ctx := context.Background()
	b.Publish(ev(1))
	b.Publish(ev(2))

	ch, err := b.Subscribe(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Publish more while the backlog is being read: no gap, no duplicate.
	b.Publish(ev(3))
	b.Publish(ev(4))

	var got []int64
	for e := range ch {
		got = append(got, e.Seq)
		if len(got) == 4 {
			break
		}
	}
	want := []int64{1, 2, 3, 4}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v (no gap, no duplicate)", got, want)
		}
	}
}

func TestBus_SubscribeSinceSkipsOlder(t *testing.T) {
	b, _ := newTestBus(t)
	ctx := context.Background()
	b.Publish(ev(1))
	b.Publish(ev(2))
	b.Publish(ev(3))
	ch, err := b.Subscribe(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	var got []int64
	for e := range ch {
		got = append(got, e.Seq)
		if len(got) == 2 {
			break
		}
	}
	if len(got) != 2 || got[0] != 2 || got[1] != 3 {
		t.Fatalf("got %v, want [2 3]", got)
	}
}

func TestBus_SlowSubscriberDroppedNotBlocking(t *testing.T) {
	b, _ := newTestBus(t)
	ctx := context.Background()
	ch, err := b.Subscribe(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Do not read: let the subscriber buffer fill and overflow.
	for i := 0; i < subBuffer+10; i++ {
		b.Publish(ev(i))
	}
	// The subscriber must have been dropped with a final overflow event.
	var last apitypes.Event
	for e := range ch {
		last = e
	}
	if last.Type != apitypes.EventOverflow {
		t.Fatalf("last event = %s, want overflow", last.Type)
	}
	// The publisher never blocked: a fresh subscriber still works.
	ch2, err := b.Subscribe(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	b.Publish(ev(999))
	var got apitypes.Event
	for e := range ch2 {
		got = e
		if e.Seq == 267 {
			break
		}
	}
	if got.Seq != 267 {
		t.Fatalf("fresh subscriber got seq %d, want 267 (live event)", got.Seq)
	}
}

func TestBus_PublishAfterCloseSafe(t *testing.T) {
	b, _ := newTestBus(t)
	ctx := context.Background()
	ch, err := b.Subscribe(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	b.Close()
	b.Publish(ev(1)) // must not panic
	if _, ok := <-ch; ok {
		t.Fatalf("subscriber channel not closed after bus close")
	}
	// A subscribe after close returns a closed channel.
	ch2, err := b.Subscribe(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := <-ch2; ok {
		t.Fatalf("post-close subscribe not closed")
	}
}

func TestStore_PrunesByCountAndAge(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st := testutil.TempStore(t)
	s := NewStore(st, clk)
	ctx := context.Background()

	// 10001 events: the oldest is pruned by count.
	for i := 0; i < RetentionCount+1; i++ {
		if _, err := s.Append(ctx, ev(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := st.EventsSince(ctx, 0, 20000)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != RetentionCount {
		t.Fatalf("after count prune: %d events, want %d", len(rows), RetentionCount)
	}
	if rows[0].Seq != 2 {
		t.Fatalf("oldest seq = %d, want 2 (the 10001st pruned the 1st)", rows[0].Seq)
	}

	// Age: an event older than 7 days is pruned.
	old := clk.Now().Add(-8 * 24 * time.Hour)
	if _, err := s.Append(ctx, Event{Type: "old", Time: old}); err != nil {
		t.Fatal(err)
	}
	if err := s.Prune(ctx); err != nil {
		t.Fatal(err)
	}
	rows, _ = st.EventsSince(ctx, 0, 20000)
	for _, r := range rows {
		if r.Type == "old" {
			t.Fatalf("old event survived age prune")
		}
	}
}

func TestEvents_TypeConstantsMatchGuide153(t *testing.T) {
	want := []string{
		"deployment.created", "deployment.state_changed", "deployment.deleted",
		"deployment.ports_changed", "operation.finished", "service.started",
		"service.died", "service.oom", "service.unhealthy", "service.crashloop",
		"quota.exceeded", "host.disk_low", "backup.completed", "backup.failed",
		"config.applied", "agent.upgraded",
		"host.restart_needed", "host.restart_scheduled", "host.restarting", "host.restarted",
		"overflow", "events_dropped",
	}
	got := []string{
		apitypes.EventDeploymentCreated, apitypes.EventDeploymentStateChanged,
		apitypes.EventDeploymentDeleted, apitypes.EventDeploymentPortsChanged,
		apitypes.EventOperationFinished, apitypes.EventServiceStarted,
		apitypes.EventServiceDied, apitypes.EventServiceOOM,
		apitypes.EventServiceUnhealthy, apitypes.EventServiceCrashloop,
		apitypes.EventQuotaExceeded, apitypes.EventHostDiskLow,
		apitypes.EventBackupCompleted, apitypes.EventBackupFailed,
		apitypes.EventConfigApplied, apitypes.EventAgentUpgraded,
		apitypes.EventHostRestartNeeded, apitypes.EventHostRestartScheduled,
		apitypes.EventHostRestarting, apitypes.EventHostRestarted,
		apitypes.EventOverflow, apitypes.EventEventsDropped,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d constants, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("constant %d = %q, want %q", i, got[i], want[i])
		}
	}
	// Superseded names must not exist as constants.
	for _, bad := range []string{"container.died", "oom_killed", "crashlooping", "backup.finished", "proxygroup.updated"} {
		if bad == apitypes.EventServiceDied || bad == apitypes.EventServiceOOM {
			t.Fatalf("superseded name %q aliases a constant", bad)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
