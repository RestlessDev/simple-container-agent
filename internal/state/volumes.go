// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
)

// VolumeRow is one row of the volumes table.
type VolumeRow struct {
	DeploymentID string
	Name         string
	QuotaBytes   int64
	ProjectID    int
}

// UpsertVolume inserts or updates a volume row.
func (s *Store) UpsertVolume(ctx context.Context, v VolumeRow) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.UpsertVolume(ctx, v) })
}

// UpsertVolume inserts or updates a volume row.
func (tx *Tx) UpsertVolume(ctx context.Context, v VolumeRow) error {
	_, err := tx.tx.ExecContext(ctx, `INSERT INTO volumes (deployment_id, name, quota_bytes, project_id)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(deployment_id, name) DO UPDATE SET
		quota_bytes = excluded.quota_bytes, project_id = excluded.project_id`,
		v.DeploymentID, v.Name, v.QuotaBytes, v.ProjectID)
	return err
}

// ListVolumes returns the volumes of a deployment, ordered by name.
func (s *Store) ListVolumes(ctx context.Context, depID string) ([]VolumeRow, error) {
	var out []VolumeRow
	err := s.WithTx(ctx, func(tx *Tx) error {
		vs, err := tx.ListVolumes(ctx, depID)
		if err != nil {
			return err
		}
		out = vs
		return nil
	})
	return out, err
}

// ListVolumes returns the volumes of a deployment, ordered by name.
func (tx *Tx) ListVolumes(ctx context.Context, depID string) ([]VolumeRow, error) {
	rows, err := tx.tx.QueryContext(ctx, `SELECT deployment_id, name, quota_bytes, project_id
		FROM volumes WHERE deployment_id = ? ORDER BY name`, depID)
	if err != nil {
		return nil, err
	}
	var out []VolumeRow
	for rows.Next() {
		var v VolumeRow
		if err := rows.Scan(&v.DeploymentID, &v.Name, &v.QuotaBytes, &v.ProjectID); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, v)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return out, rows.Err()
}

// DeleteVolume removes one volume row.
func (s *Store) DeleteVolume(ctx context.Context, depID, name string) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.DeleteVolume(ctx, depID, name) })
}

// DeleteVolume removes one volume row.
func (tx *Tx) DeleteVolume(ctx context.Context, depID, name string) error {
	_, err := tx.tx.ExecContext(ctx, `DELETE FROM volumes WHERE deployment_id = ? AND name = ?`, depID, name)
	return err
}
