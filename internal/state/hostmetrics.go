// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
)

// HostMetric is one row of the host_metrics table (task 32).
type HostMetric struct {
	TSUnix     int64 // bucket start, seconds UTC
	Resolution int   // 5 (raw) or 60 (downsampled)
	SampleJSON []byte
}

// AppendHostMetric inserts or replaces one host metrics row.
func (s *Store) AppendHostMetric(ctx context.Context, m HostMetric) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.AppendHostMetric(ctx, m) })
}

// AppendHostMetric inserts or replaces one host metrics row.
func (tx *Tx) AppendHostMetric(ctx context.Context, m HostMetric) error {
	_, err := tx.tx.ExecContext(ctx, `INSERT OR REPLACE INTO host_metrics (ts_unix, resolution, sample_json)
		VALUES (?, ?, ?)`, m.TSUnix, m.Resolution, m.SampleJSON)
	return err
}

// RangeHostMetrics returns up to limit rows of resolution res with
// from <= ts_unix <= to and ts_unix > after, oldest first. next is the
// last ts_unix when the page is full (the pagination cursor), else 0.
func (s *Store) RangeHostMetrics(ctx context.Context, res int, from, to int64, limit int, after int64) ([]HostMetric, int64, error) {
	var out []HostMetric
	var next int64
	err := s.WithTx(ctx, func(tx *Tx) error {
		rows, n, err := tx.RangeHostMetrics(ctx, res, from, to, limit, after)
		if err != nil {
			return err
		}
		out = rows
		next = n
		return nil
	})
	return out, next, err
}

// RangeHostMetrics returns up to limit rows of resolution res with
// from <= ts_unix <= to and ts_unix > after, oldest first. next is the
// last ts_unix when more rows exist (the pagination cursor), else 0.
func (tx *Tx) RangeHostMetrics(ctx context.Context, res int, from, to int64, limit int, after int64) ([]HostMetric, int64, error) {
	rows, err := tx.tx.QueryContext(ctx, `SELECT ts_unix, sample_json FROM host_metrics
		WHERE resolution = ? AND ts_unix >= ? AND ts_unix <= ? AND ts_unix > ?
		LIMIT ?`, res, from, to, after, limit+1)
	if err != nil {
		return nil, 0, err
	}
	var out []HostMetric
	for rows.Next() {
		var m HostMetric
		if err := rows.Scan(&m.TSUnix, &m.SampleJSON); err != nil {
			_ = rows.Close()
			return nil, 0, err
		}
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

// HostMetricBuckets returns the distinct minute buckets (ts_unix/60*60)
// of resolution res rows with ts_unix <= to, oldest first (the
// downsampling job iterates them, task 32).
func (s *Store) HostMetricBuckets(ctx context.Context, res int, to int64) ([]int64, error) {
	var out []int64
	err := s.WithTx(ctx, func(tx *Tx) error {
		got, err := tx.HostMetricBuckets(ctx, res, to)
		if err != nil {
			return err
		}
		out = got
		return nil
	})
	return out, err
}

// HostMetricBuckets returns the distinct minute buckets (ts_unix/60*60)
// of resolution res rows with ts_unix <= to, oldest first.
func (tx *Tx) HostMetricBuckets(ctx context.Context, res int, to int64) ([]int64, error) {
	rows, err := tx.tx.QueryContext(ctx, `SELECT ts_unix/60*60 AS bucket FROM host_metrics
		WHERE resolution = ? AND ts_unix <= ? GROUP BY bucket ORDER BY bucket`, res, to)
	if err != nil {
		return nil, err
	}
	var out []int64
	for rows.Next() {
		var b int64
		if err := rows.Scan(&b); err != nil {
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

// DeleteHostMetricsOlderThan deletes up to limit rows of resolution res
// with ts_unix < olderThan, returning how many were deleted (the
// reconciler-style batched prune keeps the write lock short).
func (s *Store) DeleteHostMetricsOlderThan(ctx context.Context, res int, olderThan int64, limit int) (int64, error) {
	var n int64
	err := s.WithTx(ctx, func(tx *Tx) error {
		got, err := tx.DeleteHostMetricsOlderThan(ctx, res, olderThan, limit)
		if err != nil {
			return err
		}
		n = got
		return nil
	})
	return n, err
}

// DeleteHostMetricsOlderThan deletes up to limit rows of resolution res
// with ts_unix < olderThan, returning how many were deleted.
func (tx *Tx) DeleteHostMetricsOlderThan(ctx context.Context, res int, olderThan int64, limit int) (int64, error) {
	res2, err := tx.tx.ExecContext(ctx, `DELETE FROM host_metrics
		WHERE (resolution, ts_unix) IN (SELECT resolution, ts_unix FROM host_metrics
			WHERE resolution = ? AND ts_unix < ? LIMIT ?)`,
		res, olderThan, limit)
	if err != nil {
		return 0, err
	}
	return res2.RowsAffected()
}
