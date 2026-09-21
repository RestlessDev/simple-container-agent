// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"database/sql"
	"errors"
)

// HookRun is one recorded post-deploy hook execution (task 22).
type HookRun struct {
	DeploymentID string
	HookKey      string
	RanAt        string
}

// DeleteHookRuns removes every hook run of a deployment (rollback of a
// failed create: the retry must run the hooks again).
func (s *Store) DeleteHookRuns(ctx context.Context, depID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM hook_runs WHERE deployment_id = ?`, depID)
	return err
}

// RecordHookRun records (or refreshes) a hook run. The key is
// hex(sha256(service + "\x00" + script)); reordering hooks does not
// re-run them and editing a script does.
func (s *Store) RecordHookRun(ctx context.Context, depID, hookKey string) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.RecordHookRun(ctx, depID, hookKey) })
}

// RecordHookRun records (or refreshes) a hook run inside a transaction.
func (tx *Tx) RecordHookRun(ctx context.Context, depID, hookKey string) error {
	_, err := tx.tx.ExecContext(ctx, `INSERT INTO hook_runs (deployment_id, hook_key, ran_at)
		VALUES (?, ?, ?)
		ON CONFLICT (deployment_id, hook_key) DO UPDATE SET ran_at = excluded.ran_at`,
		depID, hookKey, tx.now())
	return err
}

// HookRan reports whether the hook has run before.
func (s *Store) HookRan(ctx context.Context, depID, hookKey string) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM hook_runs WHERE deployment_id = ? AND hook_key = ?`,
		depID, hookKey).Scan(&one)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return false, err
}

// HookRan reports whether the hook has run before, inside a transaction.
func (tx *Tx) HookRan(ctx context.Context, depID, hookKey string) (bool, error) {
	var one int
	err := tx.tx.QueryRowContext(ctx,
		`SELECT 1 FROM hook_runs WHERE deployment_id = ? AND hook_key = ?`,
		depID, hookKey).Scan(&one)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return false, err
}
