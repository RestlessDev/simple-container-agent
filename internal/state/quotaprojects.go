// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"database/sql"
	"errors"
)

// QuotaProject is one row of the quota_projects table: an XFS project id
// allocated to one resource (a service's writable layer or a named
// volume) of one deployment.
type QuotaProject struct {
	ProjectID    int
	DeploymentID string
	ResourceKey  string
}

// GetQuotaProject returns the project id allocated to (depID, resourceKey),
// or (0, false, nil) if none exists yet.
func (s *Store) GetQuotaProject(ctx context.Context, depID, resourceKey string) (int, bool, error) {
	var id int
	var found bool
	err := s.WithTx(ctx, func(tx *Tx) error {
		var err error
		id, found, err = tx.GetQuotaProject(ctx, depID, resourceKey)
		return err
	})
	return id, found, err
}

// GetQuotaProject returns the project id allocated to (depID, resourceKey),
// or (0, false, nil) if none exists yet.
func (tx *Tx) GetQuotaProject(ctx context.Context, depID, resourceKey string) (int, bool, error) {
	var id int
	err := tx.tx.QueryRowContext(ctx, `SELECT project_id FROM quota_projects
		WHERE deployment_id = ? AND resource_key = ?`, depID, resourceKey).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return id, true, nil
}

// AllocateQuotaProject inserts a new (depID, resourceKey) -> projectID
// mapping. The caller picks projectID (typically the smallest unused id
// at or above the configured base); a collision is ErrConflict.
func (s *Store) AllocateQuotaProject(ctx context.Context, projectID int, depID, resourceKey string) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.AllocateQuotaProject(ctx, projectID, depID, resourceKey) })
}

// AllocateQuotaProject inserts a new (depID, resourceKey) -> projectID
// mapping. The caller picks projectID (typically the smallest unused id
// at or above the configured base); a collision is ErrConflict.
func (tx *Tx) AllocateQuotaProject(ctx context.Context, projectID int, depID, resourceKey string) error {
	_, err := tx.tx.ExecContext(ctx, `INSERT INTO quota_projects
		(project_id, deployment_id, resource_key) VALUES (?, ?, ?)`,
		projectID, depID, resourceKey)
	return wrapErr(err)
}

// ListQuotaProjectIDs returns every project id currently allocated,
// ordered ascending, used to find the smallest free id at or above the
// configured base.
func (s *Store) ListQuotaProjectIDs(ctx context.Context) ([]int, error) {
	var out []int
	err := s.WithTx(ctx, func(tx *Tx) error {
		ids, err := tx.ListQuotaProjectIDs(ctx)
		if err != nil {
			return err
		}
		out = ids
		return nil
	})
	return out, err
}

// ListQuotaProjectIDs returns every project id currently allocated,
// ordered ascending, used to find the smallest free id at or above the
// configured base.
func (tx *Tx) ListQuotaProjectIDs(ctx context.Context) ([]int, error) {
	rows, err := tx.tx.QueryContext(ctx, `SELECT project_id FROM quota_projects ORDER BY project_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int
	for rows.Next() {
		var id int
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ListQuotaProjectsForDeployment returns every project of one deployment.
func (s *Store) ListQuotaProjectsForDeployment(ctx context.Context, depID string) ([]QuotaProject, error) {
	var out []QuotaProject
	err := s.WithTx(ctx, func(tx *Tx) error {
		ps, err := tx.ListQuotaProjectsForDeployment(ctx, depID)
		if err != nil {
			return err
		}
		out = ps
		return nil
	})
	return out, err
}

// ListQuotaProjectsForDeployment returns every project of one deployment.
func (tx *Tx) ListQuotaProjectsForDeployment(ctx context.Context, depID string) ([]QuotaProject, error) {
	rows, err := tx.tx.QueryContext(ctx, `SELECT project_id, deployment_id, resource_key
		FROM quota_projects WHERE deployment_id = ?`, depID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QuotaProject
	for rows.Next() {
		var p QuotaProject
		if err := rows.Scan(&p.ProjectID, &p.DeploymentID, &p.ResourceKey); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// DeleteQuotaProjectsForDeployment releases every project of one
// deployment, freeing their ids for reuse.
func (s *Store) DeleteQuotaProjectsForDeployment(ctx context.Context, depID string) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.DeleteQuotaProjectsForDeployment(ctx, depID) })
}

// DeleteQuotaProjectsForDeployment releases every project of one
// deployment, freeing their ids for reuse.
func (tx *Tx) DeleteQuotaProjectsForDeployment(ctx context.Context, depID string) error {
	_, err := tx.tx.ExecContext(ctx, `DELETE FROM quota_projects WHERE deployment_id = ?`, depID)
	return err
}
