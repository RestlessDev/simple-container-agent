// SPDX-License-Identifier: Apache-2.0

package backup

import (
	"context"
	"sort"
	"time"
)

// BackupInfo is one known backup (used by list/discover and retention).
type BackupInfo struct {
	DeploymentID string
	BackupID     string
	CreatedAt    time.Time
	Bytes        int64
	Target       string
}

// RetainParams controls retention pruning.
type RetainParams struct {
	// Keep is the maximum count of backups to retain per deployment.
	Keep int
	// MaxAge, if non-zero, allows an age-based retention rule (library
	// support; not wired to the wire format). Backups older than MaxAge are
	// eligible for deletion.
	MaxAge time.Duration
}

// Retention prunes backups on the target. It never deletes the last
// remaining backup of a deployment)Skip and always deletes manifest-first so
// a backup disappears atomically (its parts become orphan garbage that the
// janitor collects).
type Retention struct {
	// List returns the backups known for a deployment, newest first.
	List func(ctx context.Context, deploymentID string) ([]BackupInfo, error)
	// Delete removes one backup (manifest first, then parts).
	Delete func(ctx context.Context, deploymentID, backupID string) error
	// Now is the injectable clock.
	Now func() time.Time
}

// Prune applies retention for a single deployment: keep at most Keep fresh
// backups, plus prune by age if MaxAge is set. Sorted by CreatedAt
// ascending, never deletes the last remaining one, prunes oldest-first.
func (r *Retention) Prune(ctx context.Context, deploymentID string, p RetainParams) (int, error) {
	if p.Keep <= 0 && p.MaxAge <= 0 {
		return 0, nil
	}
	now := r.now()
	backups, err := r.List(ctx, deploymentID)
	if err != nil {
		return 0, err
	}
	if len(backups) <= 1 {
		return 0, nil // never delete the last backup
	}
	sort.Slice(backups, func(i, j int) bool {
		return backups[i].CreatedAt.Before(backups[j].CreatedAt)
	})

	var toDelete []BackupInfo
	for i, b := range backups {
		fromEnd := len(backups) - i // 1 = newest
		byCount := p.Keep > 0 && fromEnd > p.Keep
		byAge := p.MaxAge > 0 && fromEnd > 1 && now.Sub(b.CreatedAt) > p.MaxAge
		if byCount || byAge {
			toDelete = append(toDelete, b)
		}
	}
	deleted := 0
	for _, b := range toDelete {
		if err := r.Delete(ctx, deploymentID, b.BackupID); err != nil {
			return deleted, err
		}
		deleted++
	}
	return deleted, nil
}

func (r *Retention) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}
