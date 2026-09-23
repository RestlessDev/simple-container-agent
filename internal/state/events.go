// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"time"
)

// Event is one row of the events table.
type Event struct {
	Seq          int64
	TS           time.Time
	Type         string
	DeploymentID string
	Service      string
	DataJSON     []byte
}

// AppendEvent inserts an event and returns its sequence number.
func (s *Store) AppendEvent(ctx context.Context, e Event) (int64, error) {
	var out int64
	err := s.WithTx(ctx, func(tx *Tx) error {
		seq, err := tx.AppendEvent(ctx, e)
		if err != nil {
			return err
		}
		out = seq
		return nil
	})
	return out, err
}

// AppendEvent inserts an event and returns its sequence number.
func (tx *Tx) AppendEvent(ctx context.Context, e Event) (int64, error) {
	ts := tx.now()
	if !e.TS.IsZero() {
		ts = e.TS.UTC().Format(timeRFC3339Nano)
	}
	res, err := tx.tx.ExecContext(ctx, `INSERT INTO events (ts, type, deployment_id, service, data_json)
		VALUES (?, ?, ?, ?, ?)`,
		ts, e.Type, e.DeploymentID, e.Service, jsonOr(e.DataJSON, "{}"))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// EventsSince returns up to limit events with seq > after, oldest first.
func (s *Store) EventsSince(ctx context.Context, after int64, limit int) ([]Event, error) {
	var out []Event
	err := s.WithTx(ctx, func(tx *Tx) error {
		es, err := tx.EventsSince(ctx, after, limit)
		if err != nil {
			return err
		}
		out = es
		return nil
	})
	return out, err
}

// EventsSince returns up to limit events with seq > after, oldest first.
func (tx *Tx) EventsSince(ctx context.Context, after int64, limit int) ([]Event, error) {
	rows, err := tx.tx.QueryContext(ctx, `SELECT seq, ts, type, deployment_id, service, data_json
		FROM events WHERE seq > ? ORDER BY seq LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	var out []Event
	for rows.Next() {
		var e Event
		var ts string
		if err := rows.Scan(&e.Seq, &ts, &e.Type, &e.DeploymentID, &e.Service, &e.DataJSON); err != nil {
			_ = rows.Close()
			return nil, err
		}
		e.TS, _ = time.Parse(timeRFC3339Nano, ts)
		out = append(out, e)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return out, rows.Err()
}

// PruneEvents keeps only the newest keep events, deleting the rest.
func (s *Store) PruneEvents(ctx context.Context, keep int) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.PruneEvents(ctx, keep) })
}

// PruneEvents keeps only the newest keep events, deleting the rest.
func (tx *Tx) PruneEvents(ctx context.Context, keep int) error {
	_, err := tx.tx.ExecContext(ctx, `DELETE FROM events WHERE seq <=
		(SELECT MAX(seq) FROM events) - ?`, keep)
	return err
}

// PruneEventsOlderThan deletes events with ts < cutoff (the age half of
// the events retention, task 34).
func (s *Store) PruneEventsOlderThan(ctx context.Context, cutoff time.Time) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.PruneEventsOlderThan(ctx, cutoff) })
}

// PruneEventsOlderThan deletes events with ts < cutoff.
func (tx *Tx) PruneEventsOlderThan(ctx context.Context, cutoff time.Time) error {
	_, err := tx.tx.ExecContext(ctx, `DELETE FROM events WHERE ts < ?`,
		cutoff.UTC().Format(timeRFC3339Nano))
	return err
}
