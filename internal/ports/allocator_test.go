// SPDX-License-Identifier: Apache-2.0

package ports

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"sort"
	"sync"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
)

// fakeProbe reports every port in busy as taken.
type fakeProbe struct{ busy map[int]bool }

func (f fakeProbe) Free(proto string, port int) bool { return !f.busy[port] }

// newTestAllocator builds an allocator over a fresh temp store with a
// seeded rand, so allocations are deterministic per seed.
func newTestAllocator(t *testing.T, r Range, reserved []int, busy map[int]bool, seed int64) *Allocator {
	t.Helper()
	// #nosec G404 -- deterministic test data, not security.
	return New(testutil.TempStore(t), r, reserved, fakeProbe{busy}, rand.New(rand.NewSource(seed)))
}

// newDeployment inserts a minimal deployment row (the port_allocations
// table references deployments).
func newDeployment(t *testing.T, st *state.Store, id string) {
	t.Helper()
	if err := st.CreateDeployment(context.Background(), state.Deployment{
		ID: id, State: "running", Desired: "running", SpecJSON: []byte("{}"),
		SpecHash: "h", IDMapIndex: -1,
	}); err != nil {
		t.Fatalf("CreateDeployment(%s): %v", id, err)
	}
}

func TestDefaultRange_Is20000To39999(t *testing.T) {
	r := DefaultRange()
	if r.Lo != 20000 || r.Hi != 39999 {
		t.Fatalf("DefaultRange() = %+v, want {20000 39999}", r)
	}
	if got := r.Hi - r.Lo + 1; got != 20000 {
		t.Fatalf("DefaultRange size = %d, want 20000", got)
	}
}

func TestAllocate_SequentialWithinRange(t *testing.T) {
	a := newTestAllocator(t, Range{20000, 20099}, nil, nil, 1)
	ctx := context.Background()
	newDeployment(t, a.store, "dep-1")

	got, err := a.Allocate(ctx, "dep-1", []Request{
		{Service: "web", ContainerPort: 80, Protocol: "tcp"},
		{Service: "web", ContainerPort: 81, Protocol: "tcp"},
		{Service: "web", ContainerPort: 82, Protocol: "tcp"},
		{Service: "web", ContainerPort: 83, Protocol: "tcp"},
		{Service: "web", ContainerPort: 84, Protocol: "tcp"},
	})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	if len(got) != 5 {
		t.Fatalf("len(got) = %d, want 5", len(got))
	}
	ports := make([]int, 0, len(got))
	for _, hp := range got {
		ports = append(ports, hp)
	}
	sort.Ints(ports)
	for i, hp := range ports {
		if hp < 20000 || hp > 20099 {
			t.Fatalf("port %d out of range", hp)
		}
		if i > 0 && ports[i] != ports[i-1]+1 {
			t.Fatalf("ports not sequential: %v", ports)
		}
	}
}

func TestAllocate_SkipsReserved(t *testing.T) {
	a := newTestAllocator(t, Range{20000, 20099}, []int{20005, 20006, 20007}, nil, 1)
	ctx := context.Background()
	newDeployment(t, a.store, "dep-1")

	got, err := a.Allocate(ctx, "dep-1", []Request{
		{Service: "web", ContainerPort: 80, Protocol: "tcp"},
		{Service: "web", ContainerPort: 81, Protocol: "tcp"},
		{Service: "web", ContainerPort: 82, Protocol: "tcp"},
	})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	for _, hp := range got {
		if hp == 20005 || hp == 20006 || hp == 20007 {
			t.Fatalf("allocated reserved port %d", hp)
		}
	}
}

func TestAllocate_SkipsPortsFailingProbe(t *testing.T) {
	a := newTestAllocator(t, Range{20000, 20099}, nil, map[int]bool{20005: true, 20006: true, 20007: true}, 1)
	ctx := context.Background()
	newDeployment(t, a.store, "dep-1")

	got, err := a.Allocate(ctx, "dep-1", []Request{
		{Service: "web", ContainerPort: 80, Protocol: "tcp"},
		{Service: "web", ContainerPort: 81, Protocol: "tcp"},
		{Service: "web", ContainerPort: 82, Protocol: "tcp"},
	})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	for _, hp := range got {
		if hp == 20005 || hp == 20006 || hp == 20007 {
			t.Fatalf("allocated probe-busy port %d", hp)
		}
	}
}

func TestAllocate_TCPAndUDPIndependent(t *testing.T) {
	a := newTestAllocator(t, Range{20000, 20099}, nil, nil, 1)
	ctx := context.Background()
	newDeployment(t, a.store, "dep-1")

	got, err := a.Allocate(ctx, "dep-1", []Request{
		{Service: "web", ContainerPort: 80, Protocol: "tcp"},
		{Service: "web", ContainerPort: 80, Protocol: "udp"},
	})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	tcp := got[Key{Service: "web", ContainerPort: 80, Protocol: "tcp"}]
	udp := got[Key{Service: "web", ContainerPort: 80, Protocol: "udp"}]
	if tcp == 0 || udp == 0 {
		t.Fatalf("missing allocation: %v", got)
	}
	if tcp != udp {
		t.Fatalf("tcp = %d, udp = %d, want the same number usable once per protocol", tcp, udp)
	}
}

func TestAllocate_WantSpecificAvailable(t *testing.T) {
	a := newTestAllocator(t, Range{20000, 39999}, nil, nil, 1)
	ctx := context.Background()
	newDeployment(t, a.store, "dep-1")

	got, err := a.Allocate(ctx, "dep-1", []Request{{Service: "web", ContainerPort: 80, Protocol: "tcp", Want: 25000}})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	if hp := got[Key{Service: "web", ContainerPort: 80, Protocol: "tcp"}]; hp != 25000 {
		t.Fatalf("host port = %d, want 25000", hp)
	}
}

func TestAllocate_WantSpecificTaken(t *testing.T) {
	a := newTestAllocator(t, Range{20000, 39999}, []int{8443}, nil, 1)
	ctx := context.Background()
	newDeployment(t, a.store, "dep-1")
	newDeployment(t, a.store, "dep-2")

	if _, err := a.Allocate(ctx, "dep-1", []Request{{Service: "web", ContainerPort: 80, Protocol: "tcp", Want: 25000}}); err != nil {
		t.Fatalf("first Allocate: %v", err)
	}

	for _, tc := range []struct {
		name string
		req  Request
	}{
		{name: "allocated", req: Request{Service: "web", ContainerPort: 81, Protocol: "tcp", Want: 25000}},
		{name: "reserved", req: Request{Service: "web", ContainerPort: 82, Protocol: "tcp", Want: 8443}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := a.Allocate(ctx, "dep-2", []Request{tc.req})
			var ae *apierr.Error
			if !errors.As(err, &ae) {
				t.Fatalf("err = %v, want *apierr.Error", err)
			}
			if ae.Code != apierr.PortUnavailable {
				t.Fatalf("code = %q, want %q", ae.Code, apierr.PortUnavailable)
			}
			if ae.Status != 409 {
				t.Fatalf("status = %d, want 409", ae.Status)
			}
			if ae.Details["port"] != tc.req.Want {
				t.Fatalf("details.port = %v, want %d", ae.Details["port"], tc.req.Want)
			}
			if ae.Details["protocol"] != tc.req.Protocol {
				t.Fatalf("details.protocol = %v, want %q", ae.Details["protocol"], tc.req.Protocol)
			}
		})
	}
}

func TestAllocate_WantOutsideRangeAllowedOnlyIfNotReserved(t *testing.T) {
	a := newTestAllocator(t, Range{20000, 39999}, []int{8443}, nil, 1)
	ctx := context.Background()
	newDeployment(t, a.store, "dep-1")

	got, err := a.Allocate(ctx, "dep-1", []Request{{Service: "web", ContainerPort: 80, Protocol: "tcp", Want: 1000}})
	if err != nil {
		t.Fatalf("Allocate Want outside range: %v", err)
	}
	if hp := got[Key{Service: "web", ContainerPort: 80, Protocol: "tcp"}]; hp != 1000 {
		t.Fatalf("host port = %d, want 1000", hp)
	}

	_, err = a.Allocate(ctx, "dep-1", []Request{{Service: "web", ContainerPort: 81, Protocol: "tcp", Want: 8443}})
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.PortUnavailable {
		t.Fatalf("err = %v, want port_unavailable", err)
	}
}

func TestAllocate_StableAcrossReallocateCalls(t *testing.T) {
	a := newTestAllocator(t, Range{20000, 20099}, nil, nil, 1)
	ctx := context.Background()
	newDeployment(t, a.store, "dep-1")

	reqs := []Request{
		{Service: "web", ContainerPort: 80, Protocol: "tcp"},
		{Service: "web", ContainerPort: 81, Protocol: "tcp"},
	}
	m1, err := a.Allocate(ctx, "dep-1", reqs)
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}

	if err := a.ReleaseKeys(ctx, "dep-1", []Key{{Service: "web", ContainerPort: 81, Protocol: "tcp"}}); err != nil {
		t.Fatalf("ReleaseKeys: %v", err)
	}

	m2, err := a.Allocate(ctx, "dep-1", reqs)
	if err != nil {
		t.Fatalf("re-Allocate: %v", err)
	}
	keep := Key{Service: "web", ContainerPort: 80, Protocol: "tcp"}
	released := Key{Service: "web", ContainerPort: 81, Protocol: "tcp"}
	if m2[keep] != m1[keep] {
		t.Fatalf("kept key changed: %d -> %d", m1[keep], m2[keep])
	}
	if m2[released] == m1[released] {
		t.Fatalf("released key kept its number %d", m2[released])
	}
}

func TestAllocate_RangeExpansionCountsEachPort(t *testing.T) {
	a := newTestAllocator(t, Range{20000, 20099}, nil, nil, 1)
	ctx := context.Background()
	newDeployment(t, a.store, "dep-1")

	var reqs []Request
	for p := 8000; p <= 8010; p++ {
		reqs = append(reqs, Request{Service: "web", ContainerPort: p, Protocol: "tcp"})
	}
	got, err := a.Allocate(ctx, "dep-1", reqs)
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	if len(got) != 11 {
		t.Fatalf("len(got) = %d, want 11", len(got))
	}
	seen := map[int]bool{}
	for _, hp := range got {
		if seen[hp] {
			t.Fatalf("duplicate host port %d", hp)
		}
		seen[hp] = true
	}
}

func TestAllocate_AllOrNothing(t *testing.T) {
	a := newTestAllocator(t, Range{20000, 39999}, nil, nil, 1)
	ctx := context.Background()
	newDeployment(t, a.store, "dep-1")
	newDeployment(t, a.store, "dep-2")

	if _, err := a.Allocate(ctx, "dep-1", []Request{{Service: "web", ContainerPort: 80, Protocol: "tcp", Want: 25000}}); err != nil {
		t.Fatalf("first Allocate: %v", err)
	}

	_, err := a.Allocate(ctx, "dep-2", []Request{
		{Service: "web", ContainerPort: 80, Protocol: "tcp"},
		{Service: "web", ContainerPort: 81, Protocol: "tcp", Want: 25000},
	})
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.PortUnavailable {
		t.Fatalf("err = %v, want port_unavailable", err)
	}
	rows, err := a.store.ListPortAllocations(ctx, "dep-2")
	if err != nil {
		t.Fatalf("ListPortAllocations: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("dep-2 has %d persisted allocations, want 0 (all-or-nothing)", len(rows))
	}
}

func TestAllocate_Exhausted(t *testing.T) {
	a := newTestAllocator(t, Range{20000, 20002}, nil, nil, 1)
	ctx := context.Background()
	newDeployment(t, a.store, "dep-1")

	reqs := []Request{
		{Service: "web", ContainerPort: 80, Protocol: "tcp"},
		{Service: "web", ContainerPort: 81, Protocol: "tcp"},
		{Service: "web", ContainerPort: 82, Protocol: "tcp"},
		{Service: "web", ContainerPort: 83, Protocol: "tcp"},
	}
	_, err := a.Allocate(ctx, "dep-1", reqs)
	var ae *apierr.Error
	if !errors.As(err, &ae) {
		t.Fatalf("err = %v, want *apierr.Error", err)
	}
	if ae.Code != apierr.InsufficientCapacity {
		t.Fatalf("code = %q, want %q", ae.Code, apierr.InsufficientCapacity)
	}
	if ae.Status != 409 {
		t.Fatalf("status = %d, want 409", ae.Status)
	}
	if ae.Details["resource"] != "ports" {
		t.Fatalf("details.resource = %v, want ports", ae.Details["resource"])
	}
	if ae.Details["required"] != 4 {
		t.Fatalf("details.required = %v, want 4", ae.Details["required"])
	}
	if ae.Details["available"] != 0 {
		t.Fatalf("details.available = %v, want 0", ae.Details["available"])
	}
}

func TestAllocate_IdempotentForSameDeployment(t *testing.T) {
	a := newTestAllocator(t, Range{20000, 20099}, nil, nil, 1)
	ctx := context.Background()
	newDeployment(t, a.store, "dep-1")

	reqs := []Request{
		{Service: "web", ContainerPort: 80, Protocol: "tcp"},
		{Service: "web", ContainerPort: 81, Protocol: "tcp"},
	}
	m1, err := a.Allocate(ctx, "dep-1", reqs)
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	m2, err := a.Allocate(ctx, "dep-1", reqs)
	if err != nil {
		t.Fatalf("second Allocate: %v", err)
	}
	if !reflect.DeepEqual(m1, m2) {
		t.Fatalf("m1 = %v, m2 = %v, want equal", m1, m2)
	}
	rows, err := a.store.ListAllPortAllocations(ctx)
	if err != nil {
		t.Fatalf("ListAllPortAllocations: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %d, want 2 (no new rows on re-allocate)", len(rows))
	}
}

func TestRelease_FreesPorts(t *testing.T) {
	a := newTestAllocator(t, Range{20000, 20099}, nil, nil, 1)
	ctx := context.Background()
	newDeployment(t, a.store, "dep-1")
	newDeployment(t, a.store, "dep-2")

	reqs := []Request{
		{Service: "web", ContainerPort: 80, Protocol: "tcp"},
		{Service: "web", ContainerPort: 81, Protocol: "tcp"},
	}
	if _, err := a.Allocate(ctx, "dep-1", reqs); err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	if err := a.Release(ctx, "dep-1"); err != nil {
		t.Fatalf("Release: %v", err)
	}
	rows, err := a.store.ListAllPortAllocations(ctx)
	if err != nil {
		t.Fatalf("ListAllPortAllocations: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("rows after Release = %d, want 0", len(rows))
	}

	m2, err := a.Allocate(ctx, "dep-2", reqs)
	if err != nil {
		t.Fatalf("re-Allocate after Release: %v", err)
	}
	if len(m2) != 2 {
		t.Fatalf("len(m2) = %d, want 2", len(m2))
	}
	for _, hp := range m2 {
		if hp < 20000 || hp > 20099 {
			t.Fatalf("port %d out of range", hp)
		}
	}
}

func TestAllocate_ConcurrentNoDuplicates(t *testing.T) {
	st := testutil.TempStore(t)
	// #nosec G404 -- deterministic test data, not security.
	a := New(st, Range{20000, 20099}, nil, fakeProbe{}, rand.New(rand.NewSource(1)))
	ctx := context.Background()

	const n = 50
	for i := 0; i < n; i++ {
		newDeployment(t, st, fmt.Sprintf("dep-%d", i))
	}
	results := make([]map[Key]int, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = a.Allocate(ctx, fmt.Sprintf("dep-%d", i),
				[]Request{{Service: "web", ContainerPort: 80, Protocol: "tcp"}})
		}(i)
	}
	wg.Wait()

	seen := map[int]string{}
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("dep-%d: %v", i, errs[i])
		}
		for _, hp := range results[i] {
			if prev, ok := seen[hp]; ok {
				t.Fatalf("host port %d allocated to both %s and dep-%d", hp, prev, i)
			}
			seen[hp] = fmt.Sprintf("dep-%d", i)
		}
	}
}

func TestAllocate_DeterministicWithSeededRand(t *testing.T) {
	a1 := newTestAllocator(t, Range{20000, 20099}, nil, nil, 42)
	a2 := newTestAllocator(t, Range{20000, 20099}, nil, nil, 42)
	ctx := context.Background()
	newDeployment(t, a1.store, "dep-1")
	newDeployment(t, a2.store, "dep-1")

	reqs := []Request{
		{Service: "web", ContainerPort: 80, Protocol: "tcp"},
		{Service: "web", ContainerPort: 81, Protocol: "tcp"},
		{Service: "web", ContainerPort: 80, Protocol: "udp"},
	}
	m1, err := a1.Allocate(ctx, "dep-1", reqs)
	if err != nil {
		t.Fatalf("a1 Allocate: %v", err)
	}
	m2, err := a2.Allocate(ctx, "dep-1", reqs)
	if err != nil {
		t.Fatalf("a2 Allocate: %v", err)
	}
	if !reflect.DeepEqual(m1, m2) {
		t.Fatalf("m1 = %v, m2 = %v, want identical with the same seed", m1, m2)
	}
}
