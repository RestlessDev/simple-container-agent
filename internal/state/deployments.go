// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Deployment is one row of the deployments table. JSON columns are kept as
// raw bytes; decoding is the caller's business.
type Deployment struct {
	ID         string
	State      string
	Desired    string
	SpecJSON   []byte
	SpecHash   string
	IDMapIndex int
	// IDMapBlocks is how many consecutive userns blocks the deployment
	// owns from IDMapIndex (0 is read as 1).
	IDMapBlocks   int
	Revision      int
	HostnamesJSON []byte
	LabelsJSON    []byte
	LastErrorJSON []byte
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// DeploymentFilter filters ListDeployments. Empty fields match anything.
type DeploymentFilter struct {
	State   string
	Desired string
}

// CreateDeployment inserts d. If d.IDMapIndex == -1, the lowest unused
// index >= 0 is allocated in the same transaction.
func (s *Store) CreateDeployment(ctx context.Context, d Deployment) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.CreateDeployment(ctx, d) })
}

// CreateDeployment inserts d. If d.IDMapIndex == -1, the lowest run of
// d.IDMapBlocks (default 1) unused indexes >= 0 is allocated in the same
// transaction; ErrIDMapExhausted when none is left.
func (tx *Tx) CreateDeployment(ctx context.Context, d Deployment) error {
	idx := d.IDMapIndex
	blocks := max(d.IDMapBlocks, 1)
	if idx == -1 {
		var err error
		idx, err = tx.allocIDMapRun(ctx, blocks, "")
		if err != nil {
			return err
		}
	}
	now := tx.now()
	_, err := tx.tx.ExecContext(ctx, `INSERT INTO deployments
		(id, state, desired, spec_json, spec_hash, idmap_index, idmap_blocks, hostnames_json, labels_json, last_error_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.ID, d.State, d.Desired, jsonOr(d.SpecJSON, "{}"), d.SpecHash, idx, blocks,
		jsonOr(d.HostnamesJSON, "[]"), jsonOr(d.LabelsJSON, "{}"),
		jsonOr(d.LastErrorJSON, "null"), now, now)
	return wrapErr(err)
}

// MaxIDMapIndex bounds idmap indexes so every host id stays below 2^32
// (host_base = 1_000_000 + index*65536).
const MaxIDMapIndex = 65_000

// ErrIDMapExhausted means no run of free userns blocks of the requested
// length is left.
var ErrIDMapExhausted = errors.New("state: no free user-namespace id range")

// idmapRanges returns the [start, end) block ranges of every deployment
// except skip.
func (tx *Tx) idmapRanges(ctx context.Context, skip string) ([][2]int, error) {
	rows, err := tx.tx.QueryContext(ctx, `SELECT id, idmap_index, idmap_blocks FROM deployments`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][2]int
	for rows.Next() {
		var id string
		var idx, n int
		if err := rows.Scan(&id, &idx, &n); err != nil {
			return nil, err
		}
		if id == skip {
			continue
		}
		out = append(out, [2]int{idx, idx + max(n, 1)})
	}
	return out, rows.Err()
}

// allocIDMapRun returns the lowest start >= 0 of n consecutive blocks
// that no other deployment (except skip) owns.
func (tx *Tx) allocIDMapRun(ctx context.Context, n int, skip string) (int, error) {
	used, err := tx.idmapRanges(ctx, skip)
	if err != nil {
		return 0, err
	}
	start := 0
	for moved := true; moved; {
		moved = false
		for _, r := range used {
			if start < r[1] && r[0] < start+n {
				start, moved = r[1], true
			}
		}
	}
	if start+n-1 > MaxIDMapIndex {
		return 0, ErrIDMapExhausted
	}
	return start, nil
}

// GrowIDMap extends a deployment's userns range in place to n blocks
// (its base, and so every file's host owner, is unchanged). ErrConflict
// when the blocks after its range belong to another deployment.
func (s *Store) GrowIDMap(ctx context.Context, id string, n int) error {
	return s.WithTx(ctx, func(tx *Tx) error {
		d, err := tx.GetDeployment(ctx, id)
		if err != nil {
			return err
		}
		if max(d.IDMapBlocks, 1) >= n {
			return nil
		}
		used, err := tx.idmapRanges(ctx, id)
		if err != nil {
			return err
		}
		for _, r := range used {
			if d.IDMapIndex < r[1] && r[0] < d.IDMapIndex+n {
				return ErrConflict
			}
		}
		if d.IDMapIndex+n-1 > MaxIDMapIndex {
			return ErrIDMapExhausted
		}
		_, err = tx.tx.ExecContext(ctx, `UPDATE deployments SET idmap_blocks = ? WHERE id = ?`, n, id)
		return err
	})
}

// GetDeployment returns the deployment with id, or ErrNotFound.
func (s *Store) GetDeployment(ctx context.Context, id string) (Deployment, error) {
	var out Deployment
	err := s.WithTx(ctx, func(tx *Tx) error {
		d, err := tx.GetDeployment(ctx, id)
		if err != nil {
			return err
		}
		out = d
		return nil
	})
	return out, err
}

// GetDeployment returns the deployment with id, or ErrNotFound.
func (tx *Tx) GetDeployment(ctx context.Context, id string) (Deployment, error) {
	row := tx.tx.QueryRowContext(ctx, `SELECT id, state, desired, spec_json, spec_hash, idmap_index, idmap_blocks,
		revision, hostnames_json, labels_json, last_error_json, created_at, updated_at FROM deployments WHERE id = ?`, id)
	return scanDeployment(row.Scan)
}

// ListDeployments returns deployments matching the filter, ordered by id.
func (s *Store) ListDeployments(ctx context.Context, f DeploymentFilter) ([]Deployment, error) {
	var out []Deployment
	err := s.WithTx(ctx, func(tx *Tx) error {
		ds, err := tx.ListDeployments(ctx, f)
		if err != nil {
			return err
		}
		out = ds
		return nil
	})
	return out, err
}

// ListDeployments returns deployments matching the filter, ordered by id.
func (tx *Tx) ListDeployments(ctx context.Context, f DeploymentFilter) ([]Deployment, error) {
	query := `SELECT id, state, desired, spec_json, spec_hash, idmap_index, idmap_blocks,
		revision, hostnames_json, labels_json, last_error_json, created_at, updated_at FROM deployments`
	var args []any
	var conds []string
	if f.State != "" {
		conds = append(conds, "state = ?")
		args = append(args, f.State)
	}
	if f.Desired != "" {
		conds = append(conds, "desired = ?")
		args = append(args, f.Desired)
	}
	if len(conds) > 0 {
		// #nosec G202 -- conds are fixed strings; all values are parameterized.
		query += " WHERE " + joinConds(conds)
	}
	query += " ORDER BY id"
	rows, err := tx.tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var out []Deployment
	for rows.Next() {
		d, err := scanDeployment(rows.Scan)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, d)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return out, rows.Err()
}

// UpdateDeployment applies fn to the deployment with id inside the
// transaction and persists the result. Returns ErrNotFound if absent.
func (s *Store) UpdateDeployment(ctx context.Context, id string, fn func(*Deployment)) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.UpdateDeployment(ctx, id, fn) })
}

// UpdateDeployment applies fn to the deployment with id inside the
// transaction and persists the result. Returns ErrNotFound if absent.
func (tx *Tx) UpdateDeployment(ctx context.Context, id string, fn func(*Deployment)) error {
	d, err := tx.GetDeployment(ctx, id)
	if err != nil {
		return err
	}
	fn(&d)
	_, err = tx.tx.ExecContext(ctx, `UPDATE deployments SET
		state = ?, desired = ?, spec_json = ?, spec_hash = ?, idmap_index = ?,
		revision = ?, hostnames_json = ?, labels_json = ?, last_error_json = ?, updated_at = ?
		WHERE id = ?`,
		d.State, d.Desired, d.SpecJSON, d.SpecHash, d.IDMapIndex, d.Revision,
		jsonOr(d.HostnamesJSON, "[]"), jsonOr(d.LabelsJSON, "{}"),
		jsonOr(d.LastErrorJSON, "null"), tx.now(), id)
	return err
}

// DeleteDeployment removes the deployment (cascading to services, ports,
// volumes, secrets) and writes a tombstone. Returns ErrNotFound if absent.
func (s *Store) DeleteDeployment(ctx context.Context, id string) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.DeleteDeployment(ctx, id) })
}

// DeleteDeployment removes the deployment (cascading to services, ports,
// volumes, secrets) and writes a tombstone. Returns ErrNotFound if absent.
func (tx *Tx) DeleteDeployment(ctx context.Context, id string) error {
	var exists int
	err := tx.tx.QueryRowContext(ctx, `SELECT 1 FROM deployments WHERE id = ?`, id).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err := tx.tx.ExecContext(ctx, `INSERT INTO tombstones (id, deleted_at) VALUES (?, ?)`, id, tx.now()); err != nil {
		return err
	}
	if _, err := tx.tx.ExecContext(ctx, `DELETE FROM deployments WHERE id = ?`, id); err != nil {
		return err
	}
	_, err = tx.tx.ExecContext(ctx, `DELETE FROM deployment_metrics WHERE deployment_id = ?`, id)
	return err
}

func scanDeployment(scan func(...any) error) (Deployment, error) {
	var d Deployment
	var created, updated string
	err := scan(&d.ID, &d.State, &d.Desired, &d.SpecJSON, &d.SpecHash, &d.IDMapIndex, &d.IDMapBlocks,
		&d.Revision, &d.HostnamesJSON, &d.LabelsJSON, &d.LastErrorJSON, &created, &updated)
	if err != nil {
		return Deployment{}, wrapErr(err)
	}
	d.CreatedAt, _ = time.Parse(timeRFC3339Nano, created)
	d.UpdatedAt, _ = time.Parse(timeRFC3339Nano, updated)
	return d, nil
}

func jsonOr(b []byte, def string) []byte {
	if len(b) == 0 {
		return []byte(def)
	}
	return b
}

func joinConds(conds []string) string {
	out := conds[0]
	for _, c := range conds[1:] {
		out += " AND " + c
	}
	return out
}
