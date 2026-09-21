// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
)

// PutSecret stores ciphertext for (deployment, name).
func (s *Store) PutSecret(ctx context.Context, depID, name string, blob []byte) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.PutSecret(ctx, depID, name, blob) })
}

// PutSecret stores ciphertext for (deployment, name).
func (tx *Tx) PutSecret(ctx context.Context, depID, name string, blob []byte) error {
	_, err := tx.tx.ExecContext(ctx, `INSERT INTO secrets (deployment_id, name, blob) VALUES (?, ?, ?)
		ON CONFLICT(deployment_id, name) DO UPDATE SET blob = excluded.blob`,
		depID, name, blob)
	return err
}

// GetSecret returns the ciphertext for (deployment, name), or ErrNotFound.
func (s *Store) GetSecret(ctx context.Context, depID, name string) ([]byte, error) {
	var out []byte
	err := s.WithTx(ctx, func(tx *Tx) error {
		b, err := tx.GetSecret(ctx, depID, name)
		if err != nil {
			return err
		}
		out = b
		return nil
	})
	return out, err
}

// GetSecret returns the ciphertext for (deployment, name), or ErrNotFound.
func (tx *Tx) GetSecret(ctx context.Context, depID, name string) ([]byte, error) {
	var blob []byte
	err := tx.tx.QueryRowContext(ctx, `SELECT blob FROM secrets WHERE deployment_id = ? AND name = ?`, depID, name).Scan(&blob)
	if err != nil {
		return nil, wrapErr(err)
	}
	return blob, nil
}

// ListSecrets returns the secret names of a deployment, ordered by name.
func (s *Store) ListSecrets(ctx context.Context, depID string) ([]string, error) {
	var out []string
	err := s.WithTx(ctx, func(tx *Tx) error {
		names, err := tx.ListSecrets(ctx, depID)
		if err != nil {
			return err
		}
		out = names
		return nil
	})
	return out, err
}

// ListSecrets returns the secret names of a deployment, ordered by name.
func (tx *Tx) ListSecrets(ctx context.Context, depID string) ([]string, error) {
	rows, err := tx.tx.QueryContext(ctx, `SELECT name FROM secrets WHERE deployment_id = ? ORDER BY name`, depID)
	if err != nil {
		return nil, err
	}
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, name)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return out, rows.Err()
}

// DeleteSecrets removes every secret of a deployment.
func (s *Store) DeleteSecrets(ctx context.Context, depID string) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.DeleteSecrets(ctx, depID) })
}

// DeleteSecrets removes every secret of a deployment.
func (tx *Tx) DeleteSecrets(ctx context.Context, depID string) error {
	_, err := tx.tx.ExecContext(ctx, `DELETE FROM secrets WHERE deployment_id = ?`, depID)
	return err
}
