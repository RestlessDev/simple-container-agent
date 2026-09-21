// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"time"
)

// Operation is one row of the operations table.
type Operation struct {
	ID           string
	DeploymentID string
	Kind         string
	State        string
	ProgressJSON []byte
	ResultJSON   []byte
	ErrorJSON    []byte
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// CreateOperation inserts a new operation.
func (s *Store) CreateOperation(ctx context.Context, op Operation) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.CreateOperation(ctx, op) })
}

// CreateOperation inserts a new operation.
func (tx *Tx) CreateOperation(ctx context.Context, op Operation) error {
	now := tx.now()
	_, err := tx.tx.ExecContext(ctx, `INSERT INTO operations
		(id, deployment_id, kind, state, progress_json, result_json, error_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		op.ID, op.DeploymentID, op.Kind, op.State,
		jsonOr(op.ProgressJSON, "[]"), jsonOr(op.ResultJSON, "null"), jsonOr(op.ErrorJSON, "null"),
		now, now)
	return err
}

// UpdateOperation applies fn to the operation with id and persists it.
// fn's error aborts the update. Returns ErrNotFound if absent.
func (s *Store) UpdateOperation(ctx context.Context, id string, fn func(*Operation) error) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.UpdateOperation(ctx, id, fn) })
}

// UpdateOperation applies fn to the operation with id and persists it.
// fn's error aborts the update. Returns ErrNotFound if absent.
func (tx *Tx) UpdateOperation(ctx context.Context, id string, fn func(*Operation) error) error {
	op, err := tx.GetOperation(ctx, id)
	if err != nil {
		return err
	}
	if err := fn(&op); err != nil {
		return err
	}
	_, err = tx.tx.ExecContext(ctx, `UPDATE operations SET
		deployment_id = ?, kind = ?, state = ?, progress_json = ?, result_json = ?, error_json = ?, updated_at = ?
		WHERE id = ?`,
		op.DeploymentID, op.Kind, op.State,
		jsonOr(op.ProgressJSON, "[]"), jsonOr(op.ResultJSON, "null"), jsonOr(op.ErrorJSON, "null"),
		tx.now(), id)
	return err
}

// GetOperation returns the operation with id, or ErrNotFound.
func (s *Store) GetOperation(ctx context.Context, id string) (Operation, error) {
	var out Operation
	err := s.WithTx(ctx, func(tx *Tx) error {
		op, err := tx.GetOperation(ctx, id)
		if err != nil {
			return err
		}
		out = op
		return nil
	})
	return out, err
}

// GetOperation returns the operation with id, or ErrNotFound.
func (tx *Tx) GetOperation(ctx context.Context, id string) (Operation, error) {
	var op Operation
	var created, updated string
	err := tx.tx.QueryRowContext(ctx, `SELECT id, deployment_id, kind, state, progress_json,
		result_json, error_json, created_at, updated_at FROM operations WHERE id = ?`, id).
		Scan(&op.ID, &op.DeploymentID, &op.Kind, &op.State, &op.ProgressJSON,
			&op.ResultJSON, &op.ErrorJSON, &created, &updated)
	if err != nil {
		return Operation{}, wrapErr(err)
	}
	op.CreatedAt, _ = time.Parse(timeRFC3339Nano, created)
	op.UpdatedAt, _ = time.Parse(timeRFC3339Nano, updated)
	return op, nil
}

// ListOperations returns the operations of a deployment (or all when depID
// is empty), newest first.
func (s *Store) ListOperations(ctx context.Context, depID string) ([]Operation, error) {
	var out []Operation
	err := s.WithTx(ctx, func(tx *Tx) error {
		ops, err := tx.ListOperations(ctx, depID)
		if err != nil {
			return err
		}
		out = ops
		return nil
	})
	return out, err
}

// ListOperations returns the operations of a deployment (or all when depID
// is empty), newest first.
func (tx *Tx) ListOperations(ctx context.Context, depID string) ([]Operation, error) {
	query := `SELECT id, deployment_id, kind, state, progress_json, result_json, error_json,
		created_at, updated_at FROM operations`
	var args []any
	if depID != "" {
		query += " WHERE deployment_id = ?"
		args = append(args, depID)
	}
	query += " ORDER BY created_at DESC"
	rows, err := tx.tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var out []Operation
	for rows.Next() {
		var op Operation
		var created, updated string
		if err := rows.Scan(&op.ID, &op.DeploymentID, &op.Kind, &op.State, &op.ProgressJSON,
			&op.ResultJSON, &op.ErrorJSON, &created, &updated); err != nil {
			_ = rows.Close()
			return nil, err
		}
		op.CreatedAt, _ = time.Parse(timeRFC3339Nano, created)
		op.UpdatedAt, _ = time.Parse(timeRFC3339Nano, updated)
		out = append(out, op)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return out, rows.Err()
}

// PruneFinishedOperations deletes finished operations (succeeded or
// failed) whose updated_at is older than cutoff and returns how many were
// removed. Unfinished operations are never pruned.
func (s *Store) PruneFinishedOperations(ctx context.Context, cutoff time.Time) (int, error) {
	var out int
	err := s.WithTx(ctx, func(tx *Tx) error {
		n, err := tx.PruneFinishedOperations(ctx, cutoff)
		if err != nil {
			return err
		}
		out = n
		return nil
	})
	return out, err
}

// PruneFinishedOperations deletes finished operations (succeeded or
// failed) whose updated_at is older than cutoff and returns how many were
// removed. Unfinished operations are never pruned.
func (tx *Tx) PruneFinishedOperations(ctx context.Context, cutoff time.Time) (int, error) {
	res, err := tx.tx.ExecContext(ctx, `DELETE FROM operations
		WHERE state IN ('succeeded', 'failed') AND updated_at < ?`,
		cutoff.UTC().Format(timeRFC3339Nano))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
