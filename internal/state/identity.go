// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Identity is the stored registration result (guide §5.3): the agent id,
// the CP trust anchors, the assigned tunnel, and the host ids recorded
// at registration for clone detection.
type Identity struct {
	AgentID         string
	CPURL           string
	CPKeys          []CPKey
	TLSClientSPKI   []string
	TunnelIP        string
	OverlayCIDR     string
	TunnelMode      string
	MachineID       string
	CloudInstanceID string
	RegisteredAt    time.Time
}

// CPKey is one control-plane signing key (guide §5.3).
type CPKey struct {
	ID      string
	Ed25519 string
	Role    string
}

// GetIdentity returns the stored identity, or (zero, false, nil) when
// the agent is not registered.
func (s *Store) GetIdentity(ctx context.Context) (Identity, bool, error) {
	var out Identity
	var found bool
	err := s.WithTx(ctx, func(tx *Tx) error {
		var err error
		out, found, err = tx.GetIdentity(ctx)
		return err
	})
	return out, found, err
}

// GetIdentity returns the stored identity, or (zero, false, nil) when
// the agent is not registered.
func (tx *Tx) GetIdentity(ctx context.Context) (Identity, bool, error) {
	var id Identity
	var keysJSON, spkiJSON, registeredAt string
	err := tx.tx.QueryRowContext(ctx, `SELECT agent_id, cp_url, cp_keys_json, tls_client_spki_json,
		tunnel_ip, overlay_cidr, tunnel_mode, machine_id, cloud_instance_id, registered_at
		FROM identity WHERE id = 1`).Scan(
		&id.AgentID, &id.CPURL, &keysJSON, &spkiJSON, &id.TunnelIP, &id.OverlayCIDR, &id.TunnelMode,
		&id.MachineID, &id.CloudInstanceID, &registeredAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Identity{}, false, nil
	}
	if err != nil {
		return Identity{}, false, err
	}
	if err := json.Unmarshal([]byte(keysJSON), &id.CPKeys); err != nil {
		return Identity{}, false, err
	}
	if err := json.Unmarshal([]byte(spkiJSON), &id.TLSClientSPKI); err != nil {
		return Identity{}, false, err
	}
	id.RegisteredAt, err = time.Parse(time.RFC3339Nano, registeredAt)
	if err != nil {
		return Identity{}, false, err
	}
	return id, true, nil
}

// SetIdentity stores the registration result (idempotent upsert).
func (s *Store) SetIdentity(ctx context.Context, id Identity) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.SetIdentity(ctx, id) })
}

// DeleteIdentity removes the registration row (decommission, guide
// §10.8). A missing row is not an error.
func (s *Store) DeleteIdentity(ctx context.Context) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.DeleteIdentity(ctx) })
}

// DeleteIdentity removes the registration row.
func (tx *Tx) DeleteIdentity(ctx context.Context) error {
	_, err := tx.tx.ExecContext(ctx, `DELETE FROM identity WHERE id = 1`)
	return err
}

// SetIdentity stores the registration result (idempotent upsert).
func (tx *Tx) SetIdentity(ctx context.Context, id Identity) error {
	keysJSON, err := json.Marshal(id.CPKeys)
	if err != nil {
		return err
	}
	spkiJSON, err := json.Marshal(id.TLSClientSPKI)
	if err != nil {
		return err
	}
	_, err = tx.tx.ExecContext(ctx, `INSERT INTO identity (id, agent_id, cp_url, cp_keys_json, tls_client_spki_json,
		tunnel_ip, overlay_cidr, tunnel_mode, machine_id, cloud_instance_id, registered_at)
		VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET agent_id = excluded.agent_id, cp_url = excluded.cp_url,
			cp_keys_json = excluded.cp_keys_json, tls_client_spki_json = excluded.tls_client_spki_json,
			tunnel_ip = excluded.tunnel_ip, overlay_cidr = excluded.overlay_cidr,
			tunnel_mode = excluded.tunnel_mode, machine_id = excluded.machine_id,
			cloud_instance_id = excluded.cloud_instance_id, registered_at = excluded.registered_at`,
		id.AgentID, id.CPURL, string(keysJSON), string(spkiJSON), id.TunnelIP, id.OverlayCIDR, id.TunnelMode,
		id.MachineID, id.CloudInstanceID, id.RegisteredAt.UTC().Format(time.RFC3339Nano))
	return err
}
