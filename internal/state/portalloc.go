// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
)

// PortAllocation is one row of the port_allocations table: a host port
// handed out for a (deployment, service, container_port, protocol) key.
type PortAllocation struct {
	DeploymentID  string
	Service       string
	ContainerPort int
	Protocol      string
	HostPort      int
}

// PortAllocationKey identifies an allocation row without its host port.
type PortAllocationKey struct {
	Service       string
	ContainerPort int
	Protocol      string
}

// ListPortAllocations returns the allocations of a deployment, ordered by
// host_port.
func (s *Store) ListPortAllocations(ctx context.Context, depID string) ([]PortAllocation, error) {
	var out []PortAllocation
	err := s.WithTx(ctx, func(tx *Tx) error {
		ps, err := tx.ListPortAllocations(ctx, depID)
		if err != nil {
			return err
		}
		out = ps
		return nil
	})
	return out, err
}

// ListPortAllocations returns the allocations of a deployment, ordered by
// host_port.
func (tx *Tx) ListPortAllocations(ctx context.Context, depID string) ([]PortAllocation, error) {
	rows, err := tx.tx.QueryContext(ctx, `SELECT deployment_id, service, container_port, protocol,
		host_port FROM port_allocations WHERE deployment_id = ? ORDER BY host_port`, depID)
	if err != nil {
		return nil, err
	}
	return scanPortAllocations(rows)
}

// ListAllPortAllocations returns every allocation row, ordered by
// host_port.
func (s *Store) ListAllPortAllocations(ctx context.Context) ([]PortAllocation, error) {
	var out []PortAllocation
	err := s.WithTx(ctx, func(tx *Tx) error {
		ps, err := tx.ListAllPortAllocations(ctx)
		if err != nil {
			return err
		}
		out = ps
		return nil
	})
	return out, err
}

// ListAllPortAllocations returns every allocation row, ordered by
// host_port.
func (tx *Tx) ListAllPortAllocations(ctx context.Context) ([]PortAllocation, error) {
	rows, err := tx.tx.QueryContext(ctx, `SELECT deployment_id, service, container_port, protocol,
		host_port FROM port_allocations ORDER BY host_port`)
	if err != nil {
		return nil, err
	}
	return scanPortAllocations(rows)
}

// InsertPortAllocation inserts one allocation row. Reusing a host_port for
// the same protocol yields ErrConflict.
func (s *Store) InsertPortAllocation(ctx context.Context, p PortAllocation) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.InsertPortAllocation(ctx, p) })
}

// InsertPortAllocation inserts one allocation row. Reusing a host_port for
// the same protocol yields ErrConflict.
func (tx *Tx) InsertPortAllocation(ctx context.Context, p PortAllocation) error {
	_, err := tx.tx.ExecContext(ctx, `INSERT INTO port_allocations
		(deployment_id, service, container_port, protocol, host_port)
		VALUES (?, ?, ?, ?, ?)`,
		p.DeploymentID, p.Service, p.ContainerPort, p.Protocol, p.HostPort)
	return wrapErr(err)
}

// DeletePortAllocations releases every allocation of a deployment.
func (s *Store) DeletePortAllocations(ctx context.Context, depID string) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.DeletePortAllocations(ctx, depID) })
}

// DeletePortAllocations releases every allocation of a deployment.
func (tx *Tx) DeletePortAllocations(ctx context.Context, depID string) error {
	_, err := tx.tx.ExecContext(ctx, `DELETE FROM port_allocations WHERE deployment_id = ?`, depID)
	return err
}

// DeletePortAllocationKeys releases the given allocation keys of a
// deployment (guide §11.5: ports removed by a PUT are released).
func (s *Store) DeletePortAllocationKeys(ctx context.Context, depID string, keys []PortAllocationKey) error {
	return s.WithTx(ctx, func(tx *Tx) error { return tx.DeletePortAllocationKeys(ctx, depID, keys) })
}

// DeletePortAllocationKeys releases the given allocation keys of a
// deployment (guide §11.5: ports removed by a PUT are released).
func (tx *Tx) DeletePortAllocationKeys(ctx context.Context, depID string, keys []PortAllocationKey) error {
	for _, k := range keys {
		if _, err := tx.tx.ExecContext(ctx, `DELETE FROM port_allocations
			WHERE deployment_id = ? AND service = ? AND container_port = ? AND protocol = ?`,
			depID, k.Service, k.ContainerPort, k.Protocol); err != nil {
			return err
		}
	}
	return nil
}

func scanPortAllocations(rows interface {
	Next() bool
	Scan(...any) error
	Close() error
	Err() error
}) ([]PortAllocation, error) {
	var out []PortAllocation
	for rows.Next() {
		var p PortAllocation
		if err := rows.Scan(&p.DeploymentID, &p.Service, &p.ContainerPort, &p.Protocol, &p.HostPort); err != nil {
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
