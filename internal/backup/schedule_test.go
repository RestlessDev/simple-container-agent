// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"context"
	"sync"
	"testing"
	"time"
)

func bi(dep, id string, at time.Time) BackupInfo {
	return BackupInfo{DeploymentID: dep, BackupID: id, CreatedAt: at, Target: "b2"}
}

func TestRetention_KeepLastCount(t *testing.T) {
	deleted := []string{}
	r := &Retention{
		List: func(_ context.Context, dep string) ([]BackupInfo, error) {
			// Newest first: id 05..01
			return []BackupInfo{
				bi(dep, "05", time.Date(2026, 9, 20, 5, 0, 0, 0, time.UTC)),
				bi(dep, "04", time.Date(2026, 9, 20, 4, 0, 0, 0, time.UTC)),
				bi(dep, "03", time.Date(2026, 9, 20, 3, 0, 0, 0, time.UTC)),
				bi(dep, "02", time.Date(2026, 9, 20, 2, 0, 0, 0, time.UTC)),
				bi(dep, "01", time.Date(2026, 9, 20, 1, 0, 0, 0, time.UTC)),
			}, nil
		},
		Delete: func(_ context.Context, dep, id string) error {
			deleted = append(deleted, id)
			return nil
		},
	}
	n, err := r.Prune(context.Background(), "app-1", RetainParams{Keep: 3})
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("expected 2 deleted, got %d", n)
	}
	// Oldest-first: 01 and 02 deleted; never 05.
	want := []string{"01", "02"}
	if len(deleted) != 2 || deleted[0] != "01" || deleted[1] != "02" {
		t.Fatalf("deleted order wrong: %v (want %v)", deleted, want)
	}
}

func TestRetention_NeverDeletesLastBackup(t *testing.T) {
	deleted := 0
	r := &Retention{
		List: func(_ context.Context, dep string) ([]BackupInfo, error) {
			return []BackupInfo{bi(dep, "only", time.Date(2026, 9, 20, 1, 0, 0, 0, time.UTC))}, nil
		},
		Delete: func(_ context.Context, dep, id string) error {
			deleted++
			return nil
		},
	}
	n, err := r.Prune(context.Background(), "app-1", RetainParams{Keep: 0})
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 || deleted != 0 {
		t.Fatalf("must never delete the last backup: n=%d deleted=%d", n, deleted)
	}
}

func TestRetention_AgeRuleLibrary(t *testing.T) {
	deleted := []string{}
	now := time.Date(2026, 9, 20, 6, 0, 0, 0, time.UTC)
	r := &Retention{
		List: func(_ context.Context, dep string) ([]BackupInfo, error) {
			return []BackupInfo{
				bi(dep, "yng", now.Add(-10*time.Minute)),
				bi(dep, "old", now.Add(-50*time.Hour)),
				bi(dep, "oldest", now.Add(-100*time.Hour)),
			}, nil
		},
		Delete: func(_ context.Context, dep, id string) error {
			deleted = append(deleted, id)
			return nil
		},
		Now: func() time.Time { return now },
	}
	n, err := r.Prune(context.Background(), "app-1", RetainParams{MaxAge: 48 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("expected 2 aged out, got %d (deleted=%v)", n, deleted)
	}
	if len(deleted) != 2 || deleted[0] != "oldest" || deleted[1] != "old" {
		t.Fatalf("age prune order wrong: %v", deleted)
	}
}

// ---- schedule ----

func TestSchedule_ReadsDeploymentBackupFieldAndFiresWithFakeClock(t *testing.T) {
	var mu sync.Mutex
	var ran []string
	fixed := time.Date(2026, 9, 20, 3, 0, 0, 0, time.UTC)
	s := &Schedule{
		Provider: func(context.Context) ([]ScheduledDeployment, error) {
			return []ScheduledDeployment{{
				DeploymentID: "app-1",
				Target:       "b2",
				Schedule:     "0 3 * * *",
				Retain:       7,
				Consistency:  "stop",
			}}, nil
		},
		RunOne: func(_ context.Context, dep string) (string, error) {
			mu.Lock()
			ran = append(ran, dep)
			mu.Unlock()
			return "2026-09-20T03-00-00Z", nil
		},
		UpdateLastBackupAt: func(_ context.Context, dep string, at time.Time) error { return nil },
		Now:                func() time.Time { return fixed },
	}
	s.Start(context.Background())
	// evaluate runs once at startup synchronously in loop(); await the
	// goroutine it spawns.
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := len(ran)
		mu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.Stop()
	mu.Lock()
	defer mu.Unlock()
	if len(ran) != 1 || ran[0] != "app-1" {
		t.Fatalf("expected app-1 to fire, got %v", ran)
	}
}

func TestSchedule_MissedMoreThanAnHourLateSkipped(t *testing.T) {
	var ran []string
	// due at 03:00, but "now" is 05:30 (2.5h late).
	now := time.Date(2026, 9, 20, 5, 30, 0, 0, time.UTC)
	s := &Schedule{
		Provider: func(context.Context) ([]ScheduledDeployment, error) {
			return []ScheduledDeployment{{
				DeploymentID: "app-1", Target: "b2", Schedule: "0 3 * * *", Retain: 7, Consistency: "stop",
			}}, nil
		},
		RunOne: func(_ context.Context, dep string) (string, error) {
			ran = append(ran, dep)
			return "id", nil
		},
		UpdateLastBackupAt: func(_ context.Context, dep string, at time.Time) error { return nil },
		Now:                func() time.Time { return now },
	}
	// We pre-seed next so lateness is >1h.
	s.mu.Lock()
	s.next = map[string]time.Time{"app-1": time.Date(2026, 9, 20, 3, 0, 0, 0, time.UTC)}
	s.mu.Unlock()
	s.Start(context.Background())
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	s.Stop()
	if len(ran) != 0 {
		t.Fatalf("expected the late run to be skipped, but it ran: %v", ran)
	}
}

// A run that fell due less than an hour before the agent started is run
// once at startup — unless the persisted last_backup_at shows it already
// happened (guide §16.4).
func TestSchedule_CatchesUpRecentMissedRunOnce(t *testing.T) {
	now := time.Date(2026, 9, 20, 3, 30, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		last time.Time
		want int
	}{
		{"missed", time.Time{}, 1},
		{"already ran", time.Date(2026, 9, 20, 3, 5, 0, 0, time.UTC), 0},
	} {
		var mu sync.Mutex
		ran := 0
		s := &Schedule{
			Provider: func(context.Context) ([]ScheduledDeployment, error) {
				return []ScheduledDeployment{{DeploymentID: "app-1", Target: "b2", Schedule: "0 3 * * *", LastBackupAt: tc.last}}, nil
			},
			RunOne: func(context.Context, string) (string, error) {
				mu.Lock()
				ran++
				mu.Unlock()
				return "id", nil
			},
			Now: func() time.Time { return now },
		}
		s.Start(context.Background())
		time.Sleep(200 * time.Millisecond)
		s.Stop()
		mu.Lock()
		if ran != tc.want {
			t.Fatalf("%s: ran %d times, want %d", tc.name, ran, tc.want)
		}
		mu.Unlock()
	}
}
