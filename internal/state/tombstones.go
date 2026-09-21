// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"time"
)

// PutTombstone records that id was deleted at deletedAt. The row is
// kept for 24 h (guide §11.4) so a replayed delete is a 404, then
// pruned lazily by the engine.
func (s *Store) PutTombstone(ctx context.Context, id string, deletedAt time.Time) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.PutTombstone(ctx, id, deletedAt) })
}

// PutTombstone records that id was deleted at deletedAt.
func (tx *Tx) PutTombstone(ctx context.Context, id string, deletedAt time.Time) error {
	_, err := tx.tx.ExecContext(ctx, `INSERT INTO tombstones (id, deleted_at) VALUES (?, ?)`,
		id, deletedAt.UTC().Format(timeRFC3339Nano))
	return wrapErr(err)
}

// GetTombstone returns the deletion time of id, or ErrNotFound.
func (s *Store) GetTombstone(ctx context.Context, id string) (time.Time, error) {
	var out time.Time
	err := s.WithTx(ctx, func(tx *Tx) error {
		t, err := tx.GetTombstone(ctx, id)
		if err != nil {
			return err
		}
		out = t
		return nil
	})
	return out, err
}

// GetTombstone returns the deletion time of id, or ErrNotFound.
func (tx *Tx) GetTombstone(ctx context.Context, id string) (time.Time, error) {
	var deleted string
	err := tx.tx.QueryRowContext(ctx, `SELECT deleted_at FROM tombstones WHERE id = ?`, id).
		Scan(&deleted)
	if err != nil {
		return time.Time{}, wrapErr(err)
	}
	t, _ := time.Parse(timeRFC3339Nano, deleted)
	return t, nil
}

// DeleteTombstone removes the tombstone of id (no-op when absent).
func (s *Store) DeleteTombstone(ctx context.Context, id string) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.DeleteTombstone(ctx, id) })
}

// DeleteTombstone removes the tombstone of id (no-op when absent).
func (tx *Tx) DeleteTombstone(ctx context.Context, id string) error {
	_, err := tx.tx.ExecContext(ctx, `DELETE FROM tombstones WHERE id = ?`, id)
	return err
}

// PruneTombstones deletes tombstones older than olderThan and returns
// how many were removed.
func (s *Store) PruneTombstones(ctx context.Context, olderThan time.Time) (int, error) {
	var out int
	err := s.WithTx(ctx, func(tx *Tx) error {
		n, err := tx.PruneTombstones(ctx, olderThan)
		if err != nil {
			return err
		}
		out = n
		return nil
	})
	return out, err
}

// PruneTombstones deletes tombstones older than olderThan and returns
// how many were removed.
func (tx *Tx) PruneTombstones(ctx context.Context, olderThan time.Time) (int, error) {
	res, err := tx.tx.ExecContext(ctx, `DELETE FROM tombstones WHERE deleted_at < ?`,
		olderThan.UTC().Format(timeRFC3339Nano))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
