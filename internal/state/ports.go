// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
)

// PortRow is one row of the ports table.
type PortRow struct {
	DeploymentID  string
	Service       string
	ContainerPort int
	Protocol      string
	HostPort      int
	Kind          string
	GroupsJSON    []byte
	HostnamesJSON []byte
}

// UpsertPort inserts or updates a port row. A host_port already used by a
// different row yields ErrConflict.
func (s *Store) UpsertPort(ctx context.Context, p PortRow) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.UpsertPort(ctx, p) })
}

// UpsertPort inserts or updates a port row. A host_port already used by a
// different row yields ErrConflict.
func (tx *Tx) UpsertPort(ctx context.Context, p PortRow) error {
	_, err := tx.tx.ExecContext(ctx, `INSERT INTO ports
		(deployment_id, service, container_port, protocol, host_port, kind, groups_json, hostnames_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(deployment_id, service, container_port, protocol) DO UPDATE SET
		host_port = excluded.host_port, kind = excluded.kind,
		groups_json = excluded.groups_json, hostnames_json = excluded.hostnames_json`,
		p.DeploymentID, p.Service, p.ContainerPort, p.Protocol, p.HostPort, p.Kind,
		jsonOr(p.GroupsJSON, `["default"]`), jsonOr(p.HostnamesJSON, "[]"))
	return wrapErr(err)
}

// ListPorts returns the ports of a deployment, ordered by host_port.
func (s *Store) ListPorts(ctx context.Context, depID string) ([]PortRow, error) {
	var out []PortRow
	err := s.WithTx(ctx, func(tx *Tx) error {
		ps, err := tx.ListPorts(ctx, depID)
		if err != nil {
			return err
		}
		out = ps
		return nil
	})
	return out, err
}

// ListPorts returns the ports of a deployment, ordered by host_port.
func (tx *Tx) ListPorts(ctx context.Context, depID string) ([]PortRow, error) {
	rows, err := tx.tx.QueryContext(ctx, `SELECT deployment_id, service, container_port, protocol,
		host_port, kind, groups_json, hostnames_json FROM ports WHERE deployment_id = ? ORDER BY host_port`, depID)
	if err != nil {
		return nil, err
	}
	return scanPortRows(rows)
}

// ListAllPorts returns every port row, ordered by host_port.
func (s *Store) ListAllPorts(ctx context.Context) ([]PortRow, error) {
	var out []PortRow
	err := s.WithTx(ctx, func(tx *Tx) error {
		ps, err := tx.ListAllPorts(ctx)
		if err != nil {
			return err
		}
		out = ps
		return nil
	})
	return out, err
}

// ListAllPorts returns every port row, ordered by host_port.
func (tx *Tx) ListAllPorts(ctx context.Context) ([]PortRow, error) {
	rows, err := tx.tx.QueryContext(ctx, `SELECT deployment_id, service, container_port, protocol,
		host_port, kind, groups_json, hostnames_json FROM ports ORDER BY host_port`)
	if err != nil {
		return nil, err
	}
	return scanPortRows(rows)
}

// PortInUse reports whether hostPort is allocated to any row.
func (s *Store) PortInUse(ctx context.Context, hostPort int) (bool, error) {
	var out bool
	err := s.WithTx(ctx, func(tx *Tx) error {
		b, err := tx.PortInUse(ctx, hostPort)
		if err != nil {
			return err
		}
		out = b
		return nil
	})
	return out, err
}

// PortInUse reports whether hostPort is allocated to any row.
func (tx *Tx) PortInUse(ctx context.Context, hostPort int) (bool, error) {
	var n int
	err := tx.tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM ports WHERE host_port = ?`, hostPort).Scan(&n)
	return n > 0, err
}

func scanPortRows(rows interface {
	Next() bool
	Scan(...any) error
	Close() error
	Err() error
}) ([]PortRow, error) {
	var out []PortRow
	for rows.Next() {
		var p PortRow
		if err := rows.Scan(&p.DeploymentID, &p.Service, &p.ContainerPort, &p.Protocol,
			&p.HostPort, &p.Kind, &p.GroupsJSON, &p.HostnamesJSON); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return out, rows.Err()
}
