// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
)

// Service is one row of the services table.
type Service struct {
	DeploymentID string
	Name         string
	ContainerID  string
	ImageRef     string
	ImageDigest  string
	SpecHash     string
	State        string
	RestartCount int
}

// UpsertService inserts or updates a service row.
func (s *Store) UpsertService(ctx context.Context, svc Service) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.UpsertService(ctx, svc) })
}

// UpsertService inserts or updates a service row.
func (tx *Tx) UpsertService(ctx context.Context, svc Service) error {
	_, err := tx.tx.ExecContext(ctx, `INSERT INTO services
		(deployment_id, name, container_id, image_ref, image_digest, spec_hash, state, restart_count)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(deployment_id, name) DO UPDATE SET
		container_id = excluded.container_id, image_ref = excluded.image_ref,
		image_digest = excluded.image_digest, spec_hash = excluded.spec_hash,
		state = excluded.state, restart_count = excluded.restart_count`,
		svc.DeploymentID, svc.Name, svc.ContainerID, svc.ImageRef, svc.ImageDigest,
		svc.SpecHash, svc.State, svc.RestartCount)
	return err
}

// ListServices returns the services of a deployment, ordered by name.
func (s *Store) ListServices(ctx context.Context, depID string) ([]Service, error) {
	var out []Service
	err := s.WithTx(ctx, func(tx *Tx) error {
		svcs, err := tx.ListServices(ctx, depID)
		if err != nil {
			return err
		}
		out = svcs
		return nil
	})
	return out, err
}

// ListServices returns the services of a deployment, ordered by name.
func (tx *Tx) ListServices(ctx context.Context, depID string) ([]Service, error) {
	rows, err := tx.tx.QueryContext(ctx, `SELECT deployment_id, name, container_id, image_ref,
		image_digest, spec_hash, state, restart_count FROM services WHERE deployment_id = ? ORDER BY name`, depID)
	if err != nil {
		return nil, err
	}
	var out []Service
	for rows.Next() {
		var svc Service
		if err := rows.Scan(&svc.DeploymentID, &svc.Name, &svc.ContainerID, &svc.ImageRef,
			&svc.ImageDigest, &svc.SpecHash, &svc.State, &svc.RestartCount); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, svc)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return out, rows.Err()
}

// DeleteService removes one service row.
func (s *Store) DeleteService(ctx context.Context, depID, name string) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.DeleteService(ctx, depID, name) })
}

// DeleteService removes one service row.
func (tx *Tx) DeleteService(ctx context.Context, depID, name string) error {
	_, err := tx.tx.ExecContext(ctx, `DELETE FROM services WHERE deployment_id = ? AND name = ?`, depID, name)
	return err
}

// UpdateServiceState updates the cached observed state of one service
// (the reconciler's last-observed cache, task 31).
func (s *Store) UpdateServiceState(ctx context.Context, depID, name, state string) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.UpdateServiceState(ctx, depID, name, state) })
}

// UpdateServiceState updates the cached observed state of one service.
func (tx *Tx) UpdateServiceState(ctx context.Context, depID, name, state string) error {
	_, err := tx.tx.ExecContext(ctx, `UPDATE services SET state = ? WHERE deployment_id = ? AND name = ?`,
		state, depID, name)
	return err
}
