// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
)

// KVGet returns the value for key, or ErrNotFound.
func (s *Store) KVGet(ctx context.Context, key string) ([]byte, error) {
	var out []byte
	err := s.WithTx(ctx, func(tx *Tx) error {
		v, err := tx.KVGet(ctx, key)
		if err != nil {
			return err
		}
		out = v
		return nil
	})
	return out, err
}

// KVGet returns the value for key, or ErrNotFound.
func (tx *Tx) KVGet(ctx context.Context, key string) ([]byte, error) {
	var val []byte
	err := tx.tx.QueryRowContext(ctx, `SELECT value FROM kv WHERE key = ?`, key).Scan(&val)
	if err != nil {
		return nil, wrapErr(err)
	}
	return val, nil
}

// KVPut stores key with value.
func (s *Store) KVPut(ctx context.Context, key string, val []byte) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.KVPut(ctx, key, val) })
}

// KVPut stores key with value.
func (tx *Tx) KVPut(ctx context.Context, key string, val []byte) error {
	_, err := tx.tx.ExecContext(ctx, `INSERT INTO kv (key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, val, tx.now())
	return err
}

// KVDelete removes key. A missing key is not an error.
func (s *Store) KVDelete(ctx context.Context, key string) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.KVDelete(ctx, key) })
}

// KVDelete removes key. A missing key is not an error.
func (tx *Tx) KVDelete(ctx context.Context, key string) error {
	_, err := tx.tx.ExecContext(ctx, `DELETE FROM kv WHERE key = ?`, key)
	return err
}
