// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"time"
)

// OutboxRow is one row of the webhook outbox table.
type OutboxRow struct {
	ID        int64
	URL       string
	Body      []byte
	Attempts  int
	NextAt    time.Time
	CreatedAt time.Time
}

// OutboxAdd queues a webhook delivery.
func (s *Store) OutboxAdd(ctx context.Context, url string, body []byte, nextAt time.Time) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.OutboxAdd(ctx, url, body, nextAt) })
}

// OutboxAdd queues a webhook delivery.
func (tx *Tx) OutboxAdd(ctx context.Context, url string, body []byte, nextAt time.Time) error {
	_, err := tx.tx.ExecContext(ctx, `INSERT INTO outbox (url, body, next_at, created_at)
		VALUES (?, ?, ?, ?)`,
		url, body, nextAt.UTC().Format(timeRFC3339Nano), tx.now())
	return err
}

// OutboxDue returns up to limit rows whose next_at is at or before now,
// ordered by next_at.
func (s *Store) OutboxDue(ctx context.Context, now time.Time, limit int) ([]OutboxRow, error) {
	var out []OutboxRow
	err := s.WithTx(ctx, func(tx *Tx) error {
		rows, err := tx.OutboxDue(ctx, now, limit)
		if err != nil {
			return err
		}
		out = rows
		return nil
	})
	return out, err
}

// OutboxDue returns up to limit rows whose next_at is at or before now,
// ordered by next_at.
func (tx *Tx) OutboxDue(ctx context.Context, now time.Time, limit int) ([]OutboxRow, error) {
	rows, err := tx.tx.QueryContext(ctx, `SELECT id, url, body, attempts, next_at, created_at
		FROM outbox WHERE next_at <= ? ORDER BY next_at LIMIT ?`,
		now.UTC().Format(timeRFC3339Nano), limit)
	if err != nil {
		return nil, err
	}
	var out []OutboxRow
	for rows.Next() {
		var r OutboxRow
		var next, created string
		if err := rows.Scan(&r.ID, &r.URL, &r.Body, &r.Attempts, &next, &created); err != nil {
			_ = rows.Close()
			return nil, err
		}
		r.NextAt, _ = time.Parse(timeRFC3339Nano, next)
		r.CreatedAt, _ = time.Parse(timeRFC3339Nano, created)
		out = append(out, r)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return out, rows.Err()
}

// OutboxMarkAttempt increments the attempt counter and sets the next retry
// time.
func (s *Store) OutboxMarkAttempt(ctx context.Context, id int64, nextAt time.Time) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.OutboxMarkAttempt(ctx, id, nextAt) })
}

// OutboxMarkAttempt increments the attempt counter and sets the next retry
// time.
func (tx *Tx) OutboxMarkAttempt(ctx context.Context, id int64, nextAt time.Time) error {
	_, err := tx.tx.ExecContext(ctx, `UPDATE outbox SET attempts = attempts + 1, next_at = ?
		WHERE id = ?`, nextAt.UTC().Format(timeRFC3339Nano), id)
	return err
}

// OutboxDelete removes a delivered row.
func (s *Store) OutboxDelete(ctx context.Context, id int64) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.OutboxDelete(ctx, id) })
}

// OutboxDelete removes a delivered row.
func (tx *Tx) OutboxDelete(ctx context.Context, id int64) error {
	_, err := tx.tx.ExecContext(ctx, `DELETE FROM outbox WHERE id = ?`, id)
	return err
}
