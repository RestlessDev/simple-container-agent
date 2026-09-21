// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"errors"
	"testing"
)

// newTestDeployment inserts a minimal deployment row so FK-referencing
// tables (ports, port_allocations) can be exercised.
func newTestDeployment(t *testing.T, s *Store, id string) {
	t.Helper()
	if err := s.CreateDeployment(context.Background(), Deployment{
		ID: id, State: "running", Desired: "running", SpecJSON: []byte("{}"),
		SpecHash: "h", IDMapIndex: -1,
	}); err != nil {
		t.Fatalf("CreateDeployment(%s): %v", id, err)
	}
}

func TestPortAllocations_InsertListDelete(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	newTestDeployment(t, s, "dep-1")

	if err := s.InsertPortAllocation(ctx, PortAllocation{DeploymentID: "dep-1", Service: "web", ContainerPort: 80, Protocol: "tcp", HostPort: 20000}); err != nil {
		t.Fatalf("InsertPortAllocation: %v", err)
	}
	if err := s.InsertPortAllocation(ctx, PortAllocation{DeploymentID: "dep-1", Service: "web", ContainerPort: 80, Protocol: "udp", HostPort: 20000}); err != nil {
		t.Fatalf("InsertPortAllocation udp same number: %v", err)
	}
	if err := s.InsertPortAllocation(ctx, PortAllocation{DeploymentID: "dep-1", Service: "web", ContainerPort: 81, Protocol: "tcp", HostPort: 20001}); err != nil {
		t.Fatalf("InsertPortAllocation: %v", err)
	}

	got, err := s.ListPortAllocations(ctx, "dep-1")
	if err != nil {
		t.Fatalf("ListPortAllocations: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("ListPortAllocations len = %d, want 3", len(got))
	}
	if got[0].HostPort != 20000 || got[1].HostPort != 20000 || got[2].HostPort != 20001 {
		t.Fatalf("ListPortAllocations order = %v, want 20000,20000,20001", got)
	}

	all, err := s.ListAllPortAllocations(ctx)
	if err != nil {
		t.Fatalf("ListAllPortAllocations: %v", err)
	}
	if len(all) != 3 {
		t.Fatalf("ListAllPortAllocations len = %d, want 3", len(all))
	}
}

func TestPortAllocations_InsertConflictOnHostPortPerProtocol(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	newTestDeployment(t, s, "dep-1")
	newTestDeployment(t, s, "dep-2")

	if err := s.InsertPortAllocation(ctx, PortAllocation{DeploymentID: "dep-1", Service: "web", ContainerPort: 80, Protocol: "tcp", HostPort: 20000}); err != nil {
		t.Fatalf("InsertPortAllocation: %v", err)
	}
	// Same host port, same protocol, different deployment: conflict.
	err := s.InsertPortAllocation(ctx, PortAllocation{DeploymentID: "dep-2", Service: "web", ContainerPort: 80, Protocol: "tcp", HostPort: 20000})
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("InsertPortAllocation reuse tcp = %v, want ErrConflict", err)
	}
	// Same host port, different protocol: allowed (guide §13.1).
	if err := s.InsertPortAllocation(ctx, PortAllocation{DeploymentID: "dep-2", Service: "web", ContainerPort: 80, Protocol: "udp", HostPort: 20000}); err != nil {
		t.Fatalf("InsertPortAllocation udp = %v, want nil", err)
	}
}

func TestPortAllocations_DeleteKeysAndAll(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	newTestDeployment(t, s, "dep-1")

	for _, p := range []PortAllocation{
		{DeploymentID: "dep-1", Service: "web", ContainerPort: 80, Protocol: "tcp", HostPort: 20000},
		{DeploymentID: "dep-1", Service: "web", ContainerPort: 81, Protocol: "tcp", HostPort: 20001},
		{DeploymentID: "dep-1", Service: "web", ContainerPort: 82, Protocol: "tcp", HostPort: 20002},
	} {
		if err := s.InsertPortAllocation(ctx, p); err != nil {
			t.Fatalf("InsertPortAllocation: %v", err)
		}
	}

	if err := s.DeletePortAllocationKeys(ctx, "dep-1", []PortAllocationKey{{Service: "web", ContainerPort: 81, Protocol: "tcp"}}); err != nil {
		t.Fatalf("DeletePortAllocationKeys: %v", err)
	}
	got, err := s.ListPortAllocations(ctx, "dep-1")
	if err != nil {
		t.Fatalf("ListPortAllocations: %v", err)
	}
	if len(got) != 2 || got[0].ContainerPort != 80 || got[1].ContainerPort != 82 {
		t.Fatalf("after DeletePortAllocationKeys = %v, want ports 80 and 82", got)
	}

	if err := s.DeletePortAllocations(ctx, "dep-1"); err != nil {
		t.Fatalf("DeletePortAllocations: %v", err)
	}
	got, err = s.ListPortAllocations(ctx, "dep-1")
	if err != nil {
		t.Fatalf("ListPortAllocations: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("after DeletePortAllocations len = %d, want 0", len(got))
	}
}
