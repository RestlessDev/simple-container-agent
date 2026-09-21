// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// IdemRecord is one row of the idempotency table.
type IdemRecord struct {
	Key         string
	Method      string
	Path        string
	RequestHash string
	Status      int
	Response    []byte
	CreatedAt   time.Time
}

// IdempotencyGet returns the record for key.
func (s *Store) IdempotencyGet(ctx context.Context, key string) (IdemRecord, bool, error) {
	var out IdemRecord
	var found bool
	err := s.WithTx(ctx, func(tx *Tx) error {
		r, ok, err := tx.IdempotencyGet(ctx, key)
		if err != nil {
			return err
		}
		out, found = r, ok
		return nil
	})
	return out, found, err
}

// IdempotencyGet returns the record for key.
func (tx *Tx) IdempotencyGet(ctx context.Context, key string) (IdemRecord, bool, error) {
	var r IdemRecord
	var created string
	err := tx.tx.QueryRowContext(ctx, `SELECT key, method, path, request_hash, status, response, created_at
		FROM idempotency WHERE key = ?`, key).
		Scan(&r.Key, &r.Method, &r.Path, &r.RequestHash, &r.Status, &r.Response, &created)
	if err != nil {
		if isNoRows(err) {
			return IdemRecord{}, false, nil
		}
		return IdemRecord{}, false, err
	}
	r.CreatedAt, _ = time.Parse(timeRFC3339Nano, created)
	return r, true, nil
}

// IdempotencyPut stores a record, replacing any existing one.
func (s *Store) IdempotencyPut(ctx context.Context, r IdemRecord) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.IdempotencyPut(ctx, r) })
}

// IdempotencyPut stores a record, replacing any existing one.
func (tx *Tx) IdempotencyPut(ctx context.Context, r IdemRecord) error {
	_, err := tx.tx.ExecContext(ctx, `INSERT INTO idempotency (key, method, path, request_hash, status, response, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET method = excluded.method, path = excluded.path,
		request_hash = excluded.request_hash, status = excluded.status,
		response = excluded.response, created_at = excluded.created_at`,
		r.Key, r.Method, r.Path, r.RequestHash, r.Status, r.Response, tx.now())
	return err
}

// IdempotencyPrune deletes records older than olderThan and returns how
// many were removed.
func (s *Store) IdempotencyPrune(ctx context.Context, olderThan time.Time) (int, error) {
	var out int
	err := s.WithTx(ctx, func(tx *Tx) error {
		n, err := tx.IdempotencyPrune(ctx, olderThan)
		if err != nil {
			return err
		}
		out = n
		return nil
	})
	return out, err
}

// IdempotencyPrune deletes records older than olderThan and returns how
// many were removed.
func (tx *Tx) IdempotencyPrune(ctx context.Context, olderThan time.Time) (int, error) {
	res, err := tx.tx.ExecContext(ctx, `DELETE FROM idempotency WHERE created_at < ?`,
		olderThan.UTC().Format(timeRFC3339Nano))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

func isNoRows(err error) bool {
	return errors.Is(err, sql.ErrNoRows)
}
