// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// CrashloopingAt returns when the deployment was marked crashlooping,
// or (zero, false, nil) when it is not marked.
func (s *Store) CrashloopingAt(ctx context.Context, depID string) (time.Time, bool, error) {
	var out time.Time
	var found bool
	err := s.WithTx(ctx, func(tx *Tx) error {
		var err error
		out, found, err = tx.CrashloopingAt(ctx, depID)
		return err
	})
	return out, found, err
}

// CrashloopingAt returns when the deployment was marked crashlooping,
// or (zero, false, nil) when it is not marked.
func (tx *Tx) CrashloopingAt(ctx context.Context, depID string) (time.Time, bool, error) {
	var at string
	err := tx.tx.QueryRowContext(ctx, `SELECT crashlooping_at FROM restart_history WHERE deployment_id = ?`, depID).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	t, err := time.Parse(time.RFC3339Nano, at)
	if err != nil {
		return time.Time{}, false, err
	}
	return t, true, nil
}

// MarkCrashlooping records the crashlooping mark for a deployment.
func (s *Store) MarkCrashlooping(ctx context.Context, depID string, at time.Time) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.MarkCrashlooping(ctx, depID, at) })
}

// MarkCrashlooping records the crashlooping mark for a deployment.
func (tx *Tx) MarkCrashlooping(ctx context.Context, depID string, at time.Time) error {
	_, err := tx.tx.ExecContext(ctx, `INSERT INTO restart_history (deployment_id, crashlooping_at) VALUES (?, ?)
		ON CONFLICT(deployment_id) DO UPDATE SET crashlooping_at = excluded.crashlooping_at`,
		depID, at.UTC().Format(time.RFC3339Nano))
	return err
}

// ClearCrashlooping removes the mark (the CP acted on the deployment).
func (s *Store) ClearCrashlooping(ctx context.Context, depID string) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.ClearCrashlooping(ctx, depID) })
}

// ClearCrashlooping removes the mark (the CP acted on the deployment).
func (tx *Tx) ClearCrashlooping(ctx context.Context, depID string) error {
	_, err := tx.tx.ExecContext(ctx, `DELETE FROM restart_history WHERE deployment_id = ?`, depID)
	return err
}
