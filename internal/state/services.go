// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"errors"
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
	// Down: the service should be running and is not, as of the
	// reconciler's last pass. Written by UpdateServiceState only.
	Down bool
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
		state = excluded.state, restart_count = excluded.restart_count, down = 0`,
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
		image_digest, spec_hash, state, restart_count, down FROM services WHERE deployment_id = ? ORDER BY name`, depID)
	if err != nil {
		return nil, err
	}
	var out []Service
	for rows.Next() {
		var svc Service
		if err := rows.Scan(&svc.DeploymentID, &svc.Name, &svc.ContainerID, &svc.ImageRef,
			&svc.ImageDigest, &svc.SpecHash, &svc.State, &svc.RestartCount, &svc.Down); err != nil {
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

// UpdateServiceState updates the cached observed state of one service,
// and whether it is down while it should run (the reconciler's last-observed cache, task 31).
func (s *Store) UpdateServiceState(ctx context.Context, depID, name, state string, down bool) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.UpdateServiceState(ctx, depID, name, state, down) })
}

// UpdateServiceState updates the cached observed state of one service.
func (tx *Tx) UpdateServiceState(ctx context.Context, depID, name, state string, down bool) error {
	_, err := tx.tx.ExecContext(ctx, `UPDATE services SET state = ?, down = ? WHERE deployment_id = ? AND name = ?`,
		state, down, depID, name)
	return err
}

// ImagesOfOthers returns the image refs the services of every deployment
// but depID run from. Deployments being deleted do not count.
func (s *Store) ImagesOfOthers(ctx context.Context, depID string) ([]string, error) {
	var out []string
	err := s.WithTx(ctx, func(tx *Tx) error {
		rows, err := tx.tx.QueryContext(ctx, `SELECT DISTINCT s.image_ref FROM services s
			JOIN deployments d ON d.id = s.deployment_id
			WHERE d.id <> ? AND d.state <> 'deleting' ORDER BY s.image_ref`, depID)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var ref string
			err = errors.Join(err, rows.Scan(&ref))
			out = append(out, ref)
		}
		return errors.Join(err, rows.Err())
	})
	return out, err
}
