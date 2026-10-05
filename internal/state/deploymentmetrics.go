// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
)

// DeploymentMetric is one row of the deployment_metrics table (task 33).
type DeploymentMetric struct {
	DeploymentID string
	TSUnix       int64 // bucket start, seconds UTC
	Resolution   int   // 5 (raw) or 60 (downsampled)
	SampleJSON   []byte
}

// AppendDeploymentMetric inserts or replaces one deployment metrics row.
func (s *Store) AppendDeploymentMetric(ctx context.Context, m DeploymentMetric) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.AppendDeploymentMetric(ctx, m) })
}

// AppendDeploymentMetric inserts or replaces one deployment metrics row.
func (tx *Tx) AppendDeploymentMetric(ctx context.Context, m DeploymentMetric) error {
	_, err := tx.tx.ExecContext(ctx, `INSERT OR REPLACE INTO deployment_metrics (deployment_id, ts_unix, resolution, sample_json)
		VALUES (?, ?, ?, ?)`, m.DeploymentID, m.TSUnix, m.Resolution, m.SampleJSON)
	return err
}

// RangeDeploymentMetrics returns up to limit rows of resolution res of
// one deployment with from <= ts_unix <= to and ts_unix > after, oldest
// first. next is the last ts_unix when the page is full (the pagination
// cursor), else 0.
func (s *Store) RangeDeploymentMetrics(ctx context.Context, depID string, res int, from, to int64, limit int, after int64) ([]DeploymentMetric, int64, error) {
	var out []DeploymentMetric
	var next int64
	err := s.WithTx(ctx, func(tx *Tx) error {
		rows, n, err := tx.RangeDeploymentMetrics(ctx, depID, res, from, to, limit, after)
		if err != nil {
			return err
		}
		out = rows
		next = n
		return nil
	})
	return out, next, err
}

// RangeDeploymentMetrics returns up to limit rows of resolution res of
// one deployment with from <= ts_unix <= to and ts_unix > after, oldest
// first. next is the last ts_unix when more rows exist, else 0.
func (tx *Tx) RangeDeploymentMetrics(ctx context.Context, depID string, res int, from, to int64, limit int, after int64) ([]DeploymentMetric, int64, error) {
	rows, err := tx.tx.QueryContext(ctx, `SELECT ts_unix, sample_json FROM deployment_metrics
		WHERE deployment_id = ? AND resolution = ? AND ts_unix >= ? AND ts_unix <= ? AND ts_unix > ?
		LIMIT ?`, depID, res, from, to, after, limit+1)
	if err != nil {
		return nil, 0, err
	}
	var out []DeploymentMetric
	for rows.Next() {
		var m DeploymentMetric
		if err := rows.Scan(&m.TSUnix, &m.SampleJSON); err != nil {
			_ = rows.Close()
			return nil, 0, err
		}
		m.DeploymentID = depID
		m.Resolution = res
		out = append(out, m)
	}
	if err := rows.Close(); err != nil {
		return nil, 0, err
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	var next int64
	if len(out) > limit {
		out = out[:limit]
		next = out[len(out)-1].TSUnix
	}
	return out, next, nil
}

// DeploymentMetricBuckets returns the distinct (deployment_id, minute
// bucket) pairs of resolution res rows with ts_unix <= to, oldest first
// (the downsampling job iterates them, task 33).
func (s *Store) DeploymentMetricBuckets(ctx context.Context, res int, to int64) ([]DeploymentMetricBucket, error) {
	var out []DeploymentMetricBucket
	err := s.WithTx(ctx, func(tx *Tx) error {
		got, err := tx.DeploymentMetricBuckets(ctx, res, to)
		if err != nil {
			return err
		}
		out = got
		return nil
	})
	return out, err
}

// DeploymentMetricBucket is one (deployment_id, bucket) pair.
type DeploymentMetricBucket struct {
	DeploymentID string
	Bucket       int64 // ts_unix/60*60
}

// DeploymentMetricBuckets returns the distinct (deployment_id, minute
// bucket) pairs of resolution res rows with ts_unix <= to, oldest first.
func (tx *Tx) DeploymentMetricBuckets(ctx context.Context, res int, to int64) ([]DeploymentMetricBucket, error) {
	rows, err := tx.tx.QueryContext(ctx, `SELECT deployment_id, ts_unix/60*60 AS bucket FROM deployment_metrics
		WHERE resolution = ? AND ts_unix <= ? GROUP BY deployment_id, bucket ORDER BY bucket`, res, to)
	if err != nil {
		return nil, err
	}
	var out []DeploymentMetricBucket
	for rows.Next() {
		var b DeploymentMetricBucket
		if err := rows.Scan(&b.DeploymentID, &b.Bucket); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, b)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return out, rows.Err()
}

// DeleteDeploymentMetricsOlderThan deletes up to limit rows of
// resolution res with ts_unix < cutoff, returning how many were deleted.
func (s *Store) DeleteDeploymentMetricsOlderThan(ctx context.Context, res int, cutoff int64, limit int) (int, error) {
	var n int
	err := s.WithTx(ctx, func(tx *Tx) error {
		got, err := tx.DeleteDeploymentMetricsOlderThan(ctx, res, cutoff, limit)
		if err != nil {
			return err
		}
		n = got
		return nil
	})
	return n, err
}

// DeleteDeploymentMetricsOlderThan deletes up to limit rows of
// resolution res with ts_unix < cutoff, returning how many were deleted.
func (tx *Tx) DeleteDeploymentMetricsOlderThan(ctx context.Context, res int, cutoff int64, limit int) (int, error) {
	res2, err := tx.tx.ExecContext(ctx, `DELETE FROM deployment_metrics
		WHERE (deployment_id, resolution, ts_unix) IN (
			SELECT deployment_id, resolution, ts_unix FROM deployment_metrics
			WHERE resolution = ? AND ts_unix < ? LIMIT ?)`,
		res, cutoff, limit)
	if err != nil {
		return 0, err
	}
	n, err := res2.RowsAffected()
	return int(n), err
}

// DeleteDeploymentMetrics removes every metrics row of one deployment
// (called when the deployment is deleted, task 33).
func (s *Store) DeleteDeploymentMetrics(ctx context.Context, depID string) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.DeleteDeploymentMetrics(ctx, depID) })
}

// DeleteDeploymentMetrics removes every metrics row of one deployment.
func (tx *Tx) DeleteDeploymentMetrics(ctx context.Context, depID string) error {
	_, err := tx.tx.ExecContext(ctx, `DELETE FROM deployment_metrics WHERE deployment_id = ?`, depID)
	return err
}

// LatestDeploymentMetrics returns the most recent raw (resolution 5)
// row of every deployment, ordered by deployment_id.
func (s *Store) LatestDeploymentMetrics(ctx context.Context) ([]DeploymentMetric, error) {
	var out []DeploymentMetric
	err := s.WithTx(ctx, func(tx *Tx) error {
		got, err := tx.LatestDeploymentMetrics(ctx)
		if err != nil {
			return err
		}
		out = got
		return nil
	})
	return out, err
}

// LatestDeploymentMetrics returns the most recent raw (resolution 5)
// row of every deployment, ordered by deployment_id.
func (tx *Tx) LatestDeploymentMetrics(ctx context.Context) ([]DeploymentMetric, error) {
	rows, err := tx.tx.QueryContext(ctx, `SELECT deployment_id, ts_unix, sample_json FROM deployment_metrics
		WHERE resolution = 5 AND (deployment_id, ts_unix) IN (
			SELECT deployment_id, MAX(ts_unix) FROM deployment_metrics WHERE resolution = 5 GROUP BY deployment_id)
		ORDER BY deployment_id`)
	if err != nil {
		return nil, err
	}
	var out []DeploymentMetric
	for rows.Next() {
		var m DeploymentMetric
		if err := rows.Scan(&m.DeploymentID, &m.TSUnix, &m.SampleJSON); err != nil {
			_ = rows.Close()
			return nil, err
		}
		m.Resolution = 5
		out = append(out, m)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return out, rows.Err()
}
