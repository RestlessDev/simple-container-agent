// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"time"
)

// maxKeptRevisions is how many past specs deployment_revisions keeps
// (guide §11.5: keep last 3) for rollback.
const maxKeptRevisions = 3

// SaveRevision stores the spec of one revision of a deployment,
// keeping only the last maxKeptRevisions rows.
func (s *Store) SaveRevision(ctx context.Context, depID string, rev int, specJSON []byte, specHash string) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.SaveRevision(ctx, depID, rev, specJSON, specHash) })
}

// SaveRevision stores the spec of one revision of a deployment,
// keeping only the last maxKeptRevisions rows.
func (tx *Tx) SaveRevision(ctx context.Context, depID string, rev int, specJSON []byte, specHash string) error {
	now := tx.now()
	if _, err := tx.tx.ExecContext(ctx, `INSERT INTO deployment_revisions
		(deployment_id, revision, spec_json, spec_hash, created_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (deployment_id, revision) DO UPDATE SET
		spec_json = excluded.spec_json, spec_hash = excluded.spec_hash, created_at = excluded.created_at`,
		depID, rev, jsonOr(specJSON, "{}"), specHash, now); err != nil {
		return err
	}
	// Keep the newest maxKeptRevisions rows.
	_, err := tx.tx.ExecContext(ctx, `DELETE FROM deployment_revisions
		WHERE deployment_id = ? AND revision NOT IN (
			SELECT revision FROM deployment_revisions WHERE deployment_id = ?
			ORDER BY revision DESC LIMIT ?)`,
		depID, depID, maxKeptRevisions)
	return err
}

// GetRevision returns the stored spec of one revision, or ErrNotFound.
func (s *Store) GetRevision(ctx context.Context, depID string, rev int) (Deployment, error) {
	var out Deployment
	err := s.WithTx(ctx, func(tx *Tx) error {
		d, err := tx.GetRevision(ctx, depID, rev)
		if err != nil {
			return err
		}
		out = d
		return nil
	})
	return out, err
}

// GetRevision returns the stored spec of one revision, or ErrNotFound.
func (tx *Tx) GetRevision(ctx context.Context, depID string, rev int) (Deployment, error) {
	var d Deployment
	var created string
	err := tx.tx.QueryRowContext(ctx, `SELECT deployment_id, revision, spec_json, spec_hash, created_at
		FROM deployment_revisions WHERE deployment_id = ? AND revision = ?`, depID, rev).
		Scan(&d.ID, &d.Revision, &d.SpecJSON, &d.SpecHash, &created)
	if err != nil {
		return Deployment{}, wrapErr(err)
	}
	d.CreatedAt, _ = time.Parse(timeRFC3339Nano, created)
	return d, nil
}

// DeleteRevisionsAfter removes every stored revision newer than rev
// (a rolled-back update leaves no trace of the failed revision).
func (s *Store) DeleteRevisionsAfter(ctx context.Context, depID string, rev int) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.DeleteRevisionsAfter(ctx, depID, rev) })
}

// DeleteRevisionsAfter removes every stored revision newer than rev.
func (tx *Tx) DeleteRevisionsAfter(ctx context.Context, depID string, rev int) error {
	_, err := tx.tx.ExecContext(ctx, `DELETE FROM deployment_revisions
		WHERE deployment_id = ? AND revision > ?`, depID, rev)
	return err
}
