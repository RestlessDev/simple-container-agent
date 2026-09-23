// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// WebhookConfig is the stored webhook registration (guide §10.5).
type WebhookConfig struct {
	URL    string
	Events []string // ["*"] = all
}

// GetWebhookConfig returns the stored webhook config, or (zero, false,
// nil) when none was registered.
func (s *Store) GetWebhookConfig(ctx context.Context) (WebhookConfig, bool, error) {
	var out WebhookConfig
	var found bool
	err := s.WithTx(ctx, func(tx *Tx) error {
		var err error
		out, found, err = tx.GetWebhookConfig(ctx)
		return err
	})
	return out, found, err
}

// GetWebhookConfig returns the stored webhook config, or (zero, false,
// nil) when none was registered.
func (tx *Tx) GetWebhookConfig(ctx context.Context) (WebhookConfig, bool, error) {
	var url, events string
	err := tx.tx.QueryRowContext(ctx, `SELECT url, events FROM webhook_config WHERE id = 1`).Scan(&url, &events)
	if errors.Is(err, sql.ErrNoRows) {
		return WebhookConfig{}, false, nil
	}
	if err != nil {
		return WebhookConfig{}, false, err
	}
	var evs []string
	if err := json.Unmarshal([]byte(events), &evs); err != nil {
		return WebhookConfig{}, false, err
	}
	return WebhookConfig{URL: url, Events: evs}, true, nil
}

// SetWebhookConfig stores the webhook config (idempotent upsert).
func (s *Store) SetWebhookConfig(ctx context.Context, cfg WebhookConfig) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.SetWebhookConfig(ctx, cfg) })
}

// SetWebhookConfig stores the webhook config (idempotent upsert).
func (tx *Tx) SetWebhookConfig(ctx context.Context, cfg WebhookConfig) error {
	evs, err := json.Marshal(cfg.Events)
	if err != nil {
		return err
	}
	_, err = tx.tx.ExecContext(ctx, `INSERT INTO webhook_config (id, url, events) VALUES (1, ?, ?)
		ON CONFLICT(id) DO UPDATE SET url = excluded.url, events = excluded.events`,
		cfg.URL, string(evs))
	return err
}

// GetWebhookCursor returns the last acknowledged event seq.
func (s *Store) GetWebhookCursor(ctx context.Context) (int64, error) {
	var out int64
	err := s.WithTx(ctx, func(tx *Tx) error {
		var err error
		out, err = tx.GetWebhookCursor(ctx)
		return err
	})
	return out, err
}

// GetWebhookCursor returns the last acknowledged event seq.
func (tx *Tx) GetWebhookCursor(ctx context.Context) (int64, error) {
	var seq int64
	err := tx.tx.QueryRowContext(ctx, `SELECT seq FROM webhook_cursor WHERE id = 1`).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return seq, err
}

// SetWebhookCursor records the last acknowledged event seq.
func (s *Store) SetWebhookCursor(ctx context.Context, seq int64) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.SetWebhookCursor(ctx, seq) })
}

// SetWebhookCursor records the last acknowledged event seq.
func (tx *Tx) SetWebhookCursor(ctx context.Context, seq int64) error {
	_, err := tx.tx.ExecContext(ctx, `INSERT INTO webhook_cursor (id, seq) VALUES (1, ?)
		ON CONFLICT(id) DO UPDATE SET seq = excluded.seq`, seq)
	return err
}
