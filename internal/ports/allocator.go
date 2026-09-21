// SPDX-License-Identifier: Apache-2.0

package ports

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"sync"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/state"
)

// Key identifies one published port of a deployment: the
// (service, container_port, protocol) triple the guide §11.1 keys ports
// by.
type Key struct {
	Service       string
	ContainerPort int
	Protocol      string
}

// Request asks for a host port for one published port. Want is a specific
// host port (0 = the agent picks any free port in the range).
type Request struct {
	Service       string
	ContainerPort int
	Protocol      string
	Want          int
}

// Range is the inclusive host-port range the allocator hands out from.
type Range struct{ Lo, Hi int }

// DefaultRange is the agent's default host-port range (guide §13.1):
// 20000-39999, 20000 ports.
func DefaultRange() Range { return Range{Lo: 20000, Hi: 39999} }

// Probe reports whether a host port is currently free. The real probe
// binds the port; fakes script the answer.
type Probe interface {
	Free(proto string, port int) bool
}

// Allocator hands out host ports for published container ports:
// deterministic, collision-free across deployments, persisted in the
// port_allocations table, and verified against the host with a Probe.
type Allocator struct {
	store    *state.Store
	rng      Range
	reserved []int
	probe    Probe
	rnd      *rand.Rand
	mu       sync.Mutex // guards rnd
}

// New creates an allocator over the given store, range, reserved ports,
// probe and randomness source.
func New(st *state.Store, r Range, reserved []int, probe Probe, rnd *rand.Rand) *Allocator {
	return &Allocator{store: st, rng: r, reserved: reserved, probe: probe, rnd: rnd}
}

// maxAttempts bounds the retry loop around UNIQUE violations from
// concurrent allocators.
const maxAttempts = 5

// Allocate ensures every request of depID has a host port and returns the
// full allocation map. Existing allocations keep their numbers
// (idempotent); new ones are picked from the range, skipping reserved
// ports, ports already allocated, and ports the probe reports busy. The
// result is all-or-nothing: on any error nothing is persisted.
func (a *Allocator) Allocate(ctx context.Context, depID string, reqs []Request) (map[Key]int, error) {
	for _, r := range reqs {
		if r.Protocol != "tcp" && r.Protocol != "udp" {
			return nil, fmt.Errorf("ports: invalid protocol %q", r.Protocol)
		}
	}
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		result, toInsert, err := a.plan(ctx, depID, reqs)
		if err != nil {
			return nil, err
		}
		if len(toInsert) == 0 {
			return result, nil
		}
		err = a.store.WithTx(ctx, func(tx *state.Tx) error {
			for _, p := range toInsert {
				if err := tx.InsertPortAllocation(ctx, p); err != nil {
					return err
				}
			}
			return nil
		})
		if err == nil {
			return result, nil
		}
		if !errors.Is(err, state.ErrConflict) {
			return nil, err
		}
		lastErr = err
	}
	return nil, fmt.Errorf("ports: allocate %s: %w", depID, lastErr)
}

// portKey is a (host_port, protocol) pair; the UNIQUE constraint of the
// port_allocations table.
type portKey struct {
	port     int
	protocol string
}

// plan reads the current allocations, picks host ports for every request
// that does not have one yet, and returns the result map plus the rows to
// insert. Nothing is written; the caller inserts atomically.
func (a *Allocator) plan(ctx context.Context, depID string, reqs []Request) (map[Key]int, []state.PortAllocation, error) {
	var existing map[Key]int
	var taken map[portKey]bool
	err := a.store.WithTx(ctx, func(tx *state.Tx) error {
		rows, err := tx.ListPortAllocations(ctx, depID)
		if err != nil {
			return err
		}
		existing = make(map[Key]int, len(rows))
		for _, r := range rows {
			existing[Key{Service: r.Service, ContainerPort: r.ContainerPort, Protocol: r.Protocol}] = r.HostPort
		}
		all, err := tx.ListAllPortAllocations(ctx)
		if err != nil {
			return err
		}
		taken = make(map[portKey]bool, len(all))
		for _, r := range all {
			taken[portKey{port: r.HostPort, protocol: r.Protocol}] = true
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}

	result := make(map[Key]int, len(existing)+len(reqs))
	for k, v := range existing {
		result[k] = v
	}
	// One random start offset per Allocate call: every request scans from
	// the same point, so same-protocol ports come out sequential and TCP
	// and UDP can share a number (guide §13.1).
	n := a.rng.Hi - a.rng.Lo + 1
	a.mu.Lock()
	start := a.rnd.Intn(n)
	a.mu.Unlock()
	var toInsert []state.PortAllocation
	required := 0
	for _, r := range reqs {
		key := Key{Service: r.Service, ContainerPort: r.ContainerPort, Protocol: r.Protocol}
		if _, ok := result[key]; ok {
			continue
		}
		required++
		hp, err := a.pick(r, taken, start)
		if err != nil {
			return nil, nil, err
		}
		if hp == 0 {
			return nil, nil, a.exhausted(required, r.Protocol, taken)
		}
		result[key] = hp
		taken[portKey{port: hp, protocol: r.Protocol}] = true
		toInsert = append(toInsert, state.PortAllocation{
			DeploymentID: depID, Service: r.Service, ContainerPort: r.ContainerPort,
			Protocol: r.Protocol, HostPort: hp,
		})
	}
	return result, toInsert, nil
}

// pick chooses a host port for one request: the wanted port when set, or
// a linear scan with wraparound from the call's random start offset so
// allocations do not cluster at the range start after churn.
func (a *Allocator) pick(r Request, taken map[portKey]bool, start int) (int, error) {
	if r.Want != 0 {
		if a.isReserved(r.Want) || taken[portKey{port: r.Want, protocol: r.Protocol}] || !a.probe.Free(r.Protocol, r.Want) {
			return 0, apierr.NewCode(apierr.PortUnavailable,
				fmt.Sprintf("host port %d/%s is not available", r.Want, r.Protocol)).
				WithDetails("port", r.Want).
				WithDetails("protocol", r.Protocol)
		}
		return r.Want, nil
	}
	n := a.rng.Hi - a.rng.Lo + 1
	for i := 0; i < n; i++ {
		p := a.rng.Lo + (start+i)%n
		if a.isReserved(p) || taken[portKey{port: p, protocol: r.Protocol}] || !a.probe.Free(r.Protocol, p) {
			continue
		}
		return p, nil
	}
	return 0, nil
}

// exhausted builds the insufficient_capacity error for a request that
// found no free port. available counts ports in the range that are free
// for the request's protocol.
func (a *Allocator) exhausted(required int, proto string, taken map[portKey]bool) error {
	return apierr.NewCode(apierr.InsufficientCapacity,
		fmt.Sprintf("no free host port in range %d-%d", a.rng.Lo, a.rng.Hi)).
		WithDetails("resource", "ports").
		WithDetails("required", required).
		WithDetails("available", a.freeInRange(proto, taken))
}

// freeInRange counts ports in the range that are neither reserved nor
// allocated for proto.
func (a *Allocator) freeInRange(proto string, taken map[portKey]bool) int {
	n := 0
	for p := a.rng.Lo; p <= a.rng.Hi; p++ {
		if a.isReserved(p) {
			continue
		}
		if taken[portKey{port: p, protocol: proto}] {
			continue
		}
		n++
	}
	return n
}

// isReserved reports whether p is on the reserved list.
func (a *Allocator) isReserved(p int) bool {
	for _, r := range a.reserved {
		if r == p {
			return true
		}
	}
	return false
}

// Release frees every host port of depID.
func (a *Allocator) Release(ctx context.Context, depID string) error {
	return a.store.DeletePortAllocations(ctx, depID)
}

// ReleaseKeys frees the given keys of depID (guide §11.5: ports removed
// by a PUT are released). Other keys keep their numbers.
func (a *Allocator) ReleaseKeys(ctx context.Context, depID string, keys []Key) error {
	ks := make([]state.PortAllocationKey, len(keys))
	for i, k := range keys {
		ks[i] = state.PortAllocationKey{Service: k.Service, ContainerPort: k.ContainerPort, Protocol: k.Protocol}
	}
	return a.store.DeletePortAllocationKeys(ctx, depID, ks)
}

// ForDeployment returns the current allocation map of depID.
func (a *Allocator) ForDeployment(ctx context.Context, depID string) (map[Key]int, error) {
	rows, err := a.store.ListPortAllocations(ctx, depID)
	if err != nil {
		return nil, err
	}
	out := make(map[Key]int, len(rows))
	for _, r := range rows {
		out[Key{Service: r.Service, ContainerPort: r.ContainerPort, Protocol: r.Protocol}] = r.HostPort
	}
	return out, nil
}
