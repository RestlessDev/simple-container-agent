// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// Schedule governs the per-deployment backup schedule (guide §16.4).
// State (last_run, next_run) is persisted by the caller; the scheduler
// instance here is in-memory and reads deployment backup fields via a
// provider callback.
type Schedule struct {
	// Provider returns the effective backup schedule (target, schedule,
	// retain, consistency) for a deployment, loaded from the store.
	Provider func(ctx context.Context) ([]ScheduledDeployment, error)
	// RunOne performs one backup for a deployment and returns the backup id
	// or an error, so the scheduler can record last_backup_at and emit
	// events.
	RunOne func(ctx context.Context, depID string) (string, error)
	// UpdateLastBackupAt persists last_backup_at for a deployment.
	UpdateLastBackupAt func(ctx context.Context, depID string, at time.Time) error
	// Now is the injectable clock.
	Now func() time.Time
	// Logger.
	Logger *slog.Logger

	// State (mutex-guarded).
	mu       sync.Mutex
	lastRun  map[string]time.Time // depID -> last attempted run (start)
	next     map[string]time.Time // depID -> next due
	running  map[string]bool
	started  bool
	stop     chan struct{}
	done     chan struct{}
	inflight sync.WaitGroup
}

// ScheduledDeployment is one deployment with an active backup schedule.
type ScheduledDeployment struct {
	DeploymentID string
	Target       string
	Schedule     string
	Retain       int
	Consistency  string
	// LastBackupAt is the persisted time of the last successful backup
	// (zero if none). On first sight after an agent start it decides
	// whether a run missed while the agent was down is caught up.
	LastBackupAt time.Time
}

func (s *Schedule) logger() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.New(slog.DiscardHandler)
}

func (s *Schedule) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Start begins the scheduler loop.
func (s *Schedule) Start(ctx context.Context) {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return
	}
	s.started = true
	s.lastRun = map[string]time.Time{}
	s.next = map[string]time.Time{}
	s.running = map[string]bool{}
	s.stop = make(chan struct{})
	s.done = make(chan struct{})
	s.mu.Unlock()

	go s.loop(ctx)
}

// Run starts the scheduler and blocks until ctx is done (the app's
// background-loop contract), then stops it and waits for in-flight runs.
func (s *Schedule) Run(ctx context.Context) {
	s.Start(ctx)
	<-ctx.Done()
	s.Stop()
}

// Stop halts the scheduler loop.
func (s *Schedule) Stop() {
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()
		return
	}
	s.started = false
	close(s.stop)
	s.mu.Unlock()
	<-s.done
	s.inflight.Wait()
}

func (s *Schedule) loop(ctx context.Context) {
	defer close(s.done)
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	// Evaluate immediately at startup to catch a missed run.
	s.evaluate(ctx)
	for {
		select {
		case <-s.stop:
			return
		case <-ctx.Done():
			return
		case <-tick.C:
			s.evaluate(ctx)
		}
	}
}

// evaluate loads scheduled deployments and fires any that are due.
func (s *Schedule) evaluate(ctx context.Context) {
	deps, err := s.Provider(ctx)
	if err != nil {
		s.logger().Error("backup: schedule provider error", "err", err)
		return
	}
	now := s.now()
	for _, dep := range deps {
		c, err := parseCron(dep.Schedule)
		if err != nil {
			s.logger().Warn("backup: invalid schedule, skipping", "deployment", dep.DeploymentID, "schedule", dep.Schedule)
			continue
		}
		// If now is (strictly) past the last known next-due and more than an
		// hour late, skip this run; if less than an hour late, run once.
		s.mu.Lock()
		last, known := s.lastRun[dep.DeploymentID]
		next := s.next[dep.DeploymentID]
		if !known {
			if _, seen := s.next[dep.DeploymentID]; !seen {
				// First sight (agent start or a newly scheduled
				// deployment): a run that fell due in the last hour and
				// has not happened yet is run once now (guide §16.4).
				from := now.Add(-1 * time.Hour)
				if dep.LastBackupAt.After(from) {
					from = dep.LastBackupAt
				}
				next = c.nextAfter(from)
				s.next[dep.DeploymentID] = next
			}
		}
		due := !next.IsZero() && !now.Before(next)
		lad := now.Sub(last).Hours()
		lateness := now.Sub(next).Hours()
		_ = lad
		already := s.running[dep.DeploymentID]
		s.mu.Unlock()

		if already {
			continue
		}
		if due {
			if lateness > 1.0 {
				s.logger().Info("backup: skipping run more than an hour late",
					"deployment", dep.DeploymentID, "was_due", next)
				s.mu.Lock()
				s.next[dep.DeploymentID] = c.nextAfter(next)
				s.mu.Unlock()
				continue
			}
			s.fire(ctx, dep, c, next)
		}
	}
}

func (s *Schedule) fire(ctx context.Context, dep ScheduledDeployment, c *cron, due time.Time) {
	s.mu.Lock()
	if s.running[dep.DeploymentID] {
		s.mu.Unlock()
		return
	}
	s.running[dep.DeploymentID] = true
	s.mu.Unlock()

	s.inflight.Add(1)
	go func() {
		defer s.inflight.Done()
		defer func() {
			s.mu.Lock()
			delete(s.running, dep.DeploymentID)
			s.mu.Unlock()
		}()
		backupID, err := s.RunOne(context.WithoutCancel(ctx), dep.DeploymentID)
		s.mu.Lock()
		s.lastRun[dep.DeploymentID] = s.now()
		s.next[dep.DeploymentID] = c.nextAfter(s.now())
		s.mu.Unlock()
		if err != nil {
			s.logger().Error("backup: scheduled run failed", "deployment", dep.DeploymentID, "err", err)
			_ = backupID
			return
		}
		if s.UpdateLastBackupAt != nil {
			_ = s.UpdateLastBackupAt(context.WithoutCancel(ctx), dep.DeploymentID, s.now())
		}
	}()
}
