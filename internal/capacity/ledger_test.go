// SPDX-License-Identifier: Apache-2.0

package capacity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// fakeProbe returns a fixed free-disk percentage, or an error.
type fakeProbe struct {
	pct float64
	err error
}

func (f fakeProbe) FreePercent(ctx context.Context) (float64, error) { return f.pct, f.err }

// defaultHost is the guide §14.1 host.
func defaultHost() Host {
	return Host{MemoryBytes: 8 << 30, CPUs: 4, DiskBytes: 100 << 30, PortsTotal: 20000}
}

// defaultCfg is the guide §14 defaults.
func defaultCfg() Config {
	return Config{
		ReserveMemoryBytes:   512 << 20,
		ReserveDiskPercent:   10,
		ReserveCPUMillicores: 1000,
		OvercommitCPU:        4.0,
		OvercommitMemory:     1.0,
		OvercommitDisk:       1.0,
		MaxDeployments:       50,
		DefaultMemoryBytes:   512 << 20,
		DiskLowPercent:       10,
		DiskCriticalPercent:  3,
	}
}

func newTestLedger(t *testing.T, h Host, cfg Config, pct float64) *Ledger {
	t.Helper()
	return New(testutil.TempStore(t), h, cfg, fakeProbe{pct: pct})
}

// createDep inserts a deployment with the given spec and desired state.
func createDep(t *testing.T, st *state.Store, id, desired string, spec apitypes.DeploymentRequest) {
	t.Helper()
	b, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("marshal spec: %v", err)
	}
	if err := st.CreateDeployment(context.Background(), state.Deployment{
		ID: id, State: desired, Desired: desired, SpecJSON: b, SpecHash: "h", IDMapIndex: -1,
	}); err != nil {
		t.Fatalf("CreateDeployment(%s): %v", id, err)
	}
}

// createPorts inserts n port allocations for a deployment, starting at
// host port base (host ports must be unique per protocol).
func createPorts(t *testing.T, st *state.Store, depID string, base, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := st.InsertPortAllocation(context.Background(), state.PortAllocation{
			DeploymentID: depID, Service: "web", ContainerPort: 1000 + i, Protocol: "tcp", HostPort: base + i,
		}); err != nil {
			t.Fatalf("InsertPortAllocation: %v", err)
		}
	}
}

// budgetSpec builds a spec with a stack budget.
func budgetSpec(mem, cpu int64) apitypes.DeploymentRequest {
	return apitypes.DeploymentRequest{
		Resources: &apitypes.Resources{MemoryBytes: &mem, CPUMillicores: &cpu},
	}
}

// volumeSpec builds a spec with one volume quota.
func volumeSpec(quota int64) apitypes.DeploymentRequest {
	return apitypes.DeploymentRequest{
		Volumes: map[string]apitypes.VolumeOverlay{"data": {QuotaBytes: &quota}},
	}
}

// layerSpec builds a spec with one service layer quota.
func layerSpec(quota int64) apitypes.DeploymentRequest {
	return apitypes.DeploymentRequest{
		Services: map[string]apitypes.ServiceOverlay{
			"web": {Resources: &apitypes.ServiceResources{LayerQuotaBytes: &quota}},
		},
	}
}

// int64p returns a pointer to v.
func int64p(v int64) *int64 { return &v }

func TestSnapshot_EmptyHost(t *testing.T) {
	l := newTestLedger(t, defaultHost(), defaultCfg(), 50)
	snap, err := l.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Total.MemoryBytes != 8<<30 || snap.Total.CPUMillicores != 4000 ||
		snap.Total.DiskBytes != 100<<30 || snap.Total.Ports != 20000 {
		t.Fatalf("Total = %+v", snap.Total)
	}
	if snap.Reserved.MemoryBytes != 512<<20 || snap.Reserved.CPUMillicores != 1000 ||
		snap.Reserved.DiskBytes != 10<<30 {
		t.Fatalf("Reserved = %+v", snap.Reserved)
	}
	if snap.Committed.RunningDeployments != 0 || snap.Committed.Ports != 0 {
		t.Fatalf("Committed = %+v", snap.Committed)
	}
	if snap.Free.MemoryBytes != 8<<30-512<<20 || snap.Free.CPUMillicores != 12000 ||
		snap.Free.DiskBytes != 90<<30 || snap.Free.Ports != 20000 {
		t.Fatalf("Free = %+v", snap.Free)
	}
	if snap.Deployments.Total != 0 || snap.Deployments.Running != 0 ||
		snap.Deployments.Stopped != 0 || snap.Deployments.Max != 50 {
		t.Fatalf("Deployments = %+v", snap.Deployments)
	}
}

func TestSnapshot_CountsRunningMemoryOnly(t *testing.T) {
	l := newTestLedger(t, defaultHost(), defaultCfg(), 50)
	st := l.store
	ctx := context.Background()

	createDep(t, st, "stopped-1", "stopped", volumeSpec(2<<30))
	createPorts(t, st, "stopped-1", 20000, 3)

	snap, err := l.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Committed.RunningMemoryBytes != 0 {
		t.Fatalf("RunningMemoryBytes = %d, want 0 (stopped)", snap.Committed.RunningMemoryBytes)
	}
	if snap.Committed.DiskStoppedBytes != 2<<30 {
		t.Fatalf("DiskStoppedBytes = %d, want %d", snap.Committed.DiskStoppedBytes, 2<<30)
	}
	if snap.Committed.Ports != 3 {
		t.Fatalf("Ports = %d, want 3", snap.Committed.Ports)
	}
	if snap.Deployments.Total != 1 || snap.Deployments.Stopped != 1 {
		t.Fatalf("Deployments = %+v", snap.Deployments)
	}
}

func TestSnapshot_MatchesGuide14_1Example(t *testing.T) {
	l := newTestLedger(t, Host{MemoryBytes: 8589934592, CPUs: 4, DiskBytes: 107374182400, PortsTotal: 20000}, defaultCfg(), 50)
	st := l.store
	ctx := context.Background()

	// 8 running deployments: 512 MiB budget each, 2 GiB volume quota, 20 ports.
	for i := 0; i < 8; i++ {
		id := fmt.Sprintf("run-%d", i)
		spec := budgetSpec(536870912, 0)
		spec.Volumes = map[string]apitypes.VolumeOverlay{"data": {QuotaBytes: int64p(2147483648)}}
		createDep(t, st, id, "running", spec)
		createPorts(t, st, id, 20000+i*20, 20)
	}
	// 1 running deployment: 0 memory budget, 3000 millicores, 4 GiB volume quota, 20 ports.
	run8 := budgetSpec(0, 3000)
	run8.Volumes = map[string]apitypes.VolumeOverlay{"data": {QuotaBytes: int64p(4294967296)}}
	createDep(t, st, "run-8", "running", run8)
	createPorts(t, st, "run-8", 20160, 20)
	// 3 stopped deployments: layer quotas 2, 2, 1 GiB; one has 20 ports.
	createDep(t, st, "stop-1", "stopped", layerSpec(2147483648))
	createDep(t, st, "stop-2", "stopped", layerSpec(2147483648))
	createDep(t, st, "stop-3", "stopped", layerSpec(1073741824))
	createPorts(t, st, "stop-3", 20180, 20)

	snap, err := l.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	// Check the arithmetic (guide §14.1), not just the golden.
	if snap.Committed.RunningMemoryBytes != 4294967296 {
		t.Fatalf("RunningMemoryBytes = %d, want 4294967296", snap.Committed.RunningMemoryBytes)
	}
	if snap.Committed.RunningCPUMillicores != 3000 {
		t.Fatalf("RunningCPUMillicores = %d, want 3000", snap.Committed.RunningCPUMillicores)
	}
	if snap.Committed.RunningDeployments != 9 {
		t.Fatalf("RunningDeployments = %d, want 9", snap.Committed.RunningDeployments)
	}
	if snap.Committed.DiskRunningBytes != 21474836480 {
		t.Fatalf("DiskRunningBytes = %d, want 21474836480", snap.Committed.DiskRunningBytes)
	}
	if snap.Committed.DiskStoppedBytes != 5368709120 {
		t.Fatalf("DiskStoppedBytes = %d, want 5368709120", snap.Committed.DiskStoppedBytes)
	}
	if snap.Committed.Ports != 200 {
		t.Fatalf("Ports = %d, want 200", snap.Committed.Ports)
	}
	if snap.Free.MemoryBytes != 3758096384 {
		t.Fatalf("Free.MemoryBytes = %d, want 3758096384", snap.Free.MemoryBytes)
	}
	if snap.Free.CPUMillicores != 9000 {
		t.Fatalf("Free.CPUMillicores = %d, want 9000", snap.Free.CPUMillicores)
	}
	if snap.Free.DiskBytes != 69793218560 {
		t.Fatalf("Free.DiskBytes = %d, want 69793218560", snap.Free.DiskBytes)
	}
	if snap.Free.Ports != 19800 {
		t.Fatalf("Free.Ports = %d, want 19800", snap.Free.Ports)
	}
	if snap.Deployments.Total != 12 || snap.Deployments.Running != 9 ||
		snap.Deployments.Stopped != 3 || snap.Deployments.Max != 50 {
		t.Fatalf("Deployments = %+v", snap.Deployments)
	}

	got, err := json.MarshalIndent(snap.ToAPI(), "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	testutil.Golden(t, "snapshot_guide_14_1", got)
}

func TestCheckAdmit_MemoryFits(t *testing.T) {
	l := newTestLedger(t, defaultHost(), defaultCfg(), 50)
	if err := l.CheckAdmit(context.Background(), "dep-1", Demand{MemoryBytes: 1 << 30}, true); err != nil {
		t.Fatalf("CheckAdmit: %v", err)
	}
}

func TestCheckAdmit_MemoryExceeds(t *testing.T) {
	l := newTestLedger(t, defaultHost(), defaultCfg(), 50)
	st := l.store
	ctx := context.Background()
	for _, id := range []string{"dep-a", "dep-b", "dep-c"} {
		createDep(t, st, id, "running", budgetSpec(1<<30, 0))
	}

	err := l.CheckAdmit(ctx, "dep-1", Demand{MemoryBytes: 5 << 30}, true)
	var ae *apierr.Error
	if !errors.As(err, &ae) {
		t.Fatalf("err = %v, want *apierr.Error", err)
	}
	if ae.Code != apierr.InsufficientCapacity {
		t.Fatalf("code = %q, want insufficient_capacity", ae.Code)
	}
	if ae.Status != 409 {
		t.Fatalf("status = %d, want 409", ae.Status)
	}
	if ae.Details["resource"] != "memory" {
		t.Fatalf("resource = %v, want memory", ae.Details["resource"])
	}
	if ae.Details["required"] != int64(5<<30) {
		t.Fatalf("required = %v, want %d", ae.Details["required"], 5<<30)
	}
	if ae.Details["available"] != int64(8<<30-512<<20-3<<30) {
		t.Fatalf("available = %v, want %d", ae.Details["available"], 8<<30-512<<20-3<<30)
	}
	running, ok := ae.Details["running_deployments"].([]string)
	if !ok {
		t.Fatalf("running_deployments = %v (%T), want []string", ae.Details["running_deployments"], ae.Details["running_deployments"])
	}
	want := []string{"dep-a", "dep-b", "dep-c"}
	if !reflectEqual(running, want) {
		t.Fatalf("running_deployments = %v, want %v", running, want)
	}
}

func TestCheckAdmit_ExactFitAllowed(t *testing.T) {
	l := newTestLedger(t, defaultHost(), defaultCfg(), 50)
	free := int64(8<<30 - 512<<20)
	if err := l.CheckAdmit(context.Background(), "dep-1", Demand{MemoryBytes: free}, true); err != nil {
		t.Fatalf("CheckAdmit exact fit: %v", err)
	}
}

func TestCheckAdmit_ReserveHonored(t *testing.T) {
	l := newTestLedger(t, defaultHost(), defaultCfg(), 50)
	err := l.CheckAdmit(context.Background(), "dep-1", Demand{MemoryBytes: 8 << 30}, true)
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.InsufficientCapacity {
		t.Fatalf("err = %v, want insufficient_capacity", err)
	}
	if ae.Details["resource"] != "memory" {
		t.Fatalf("resource = %v, want memory", ae.Details["resource"])
	}
	if ae.Details["available"] != int64(8<<30-512<<20) {
		t.Fatalf("available = %v, want %d (reserve honored)", ae.Details["available"], 8<<30-512<<20)
	}
}

func TestCheckAdmit_CPUOvercommit(t *testing.T) {
	l := newTestLedger(t, defaultHost(), defaultCfg(), 50)
	ctx := context.Background()
	// free.cpu = (4000 - 1000) * 4.0 = 12000.
	if err := l.CheckAdmit(ctx, "dep-1", Demand{CPUMillicores: 12000}, true); err != nil {
		t.Fatalf("CheckAdmit exact cpu fit: %v", err)
	}
	err := l.CheckAdmit(ctx, "dep-2", Demand{CPUMillicores: 12001}, true)
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.InsufficientCapacity {
		t.Fatalf("err = %v, want insufficient_capacity", err)
	}
	if ae.Details["resource"] != "cpu" {
		t.Fatalf("resource = %v, want cpu", ae.Details["resource"])
	}
	if ae.Details["required"] != int64(12001) || ae.Details["available"] != int64(12000) {
		t.Fatalf("required/available = %v/%v, want 12001/12000", ae.Details["required"], ae.Details["available"])
	}
}

func TestCheckAdmit_DiskIncludesStopped(t *testing.T) {
	l := newTestLedger(t, defaultHost(), defaultCfg(), 50)
	st := l.store
	ctx := context.Background()
	createDep(t, st, "stopped-1", "stopped", volumeSpec(20<<30))

	err := l.CheckAdmit(ctx, "dep-1", Demand{DiskBytes: 71 << 30}, false)
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.InsufficientCapacity {
		t.Fatalf("err = %v, want insufficient_capacity", err)
	}
	if ae.Details["resource"] != "disk" {
		t.Fatalf("resource = %v, want disk", ae.Details["resource"])
	}
	if ae.Details["required"] != int64(71<<30) || ae.Details["available"] != int64(70<<30) {
		t.Fatalf("required/available = %v/%v, want %d/%d", ae.Details["required"], ae.Details["available"], 71<<30, 70<<30)
	}
}

func TestCheckAdmit_PortsExhausted(t *testing.T) {
	l := newTestLedger(t, Host{MemoryBytes: 8 << 30, CPUs: 4, DiskBytes: 100 << 30, PortsTotal: 10}, defaultCfg(), 50)
	st := l.store
	ctx := context.Background()
	createDep(t, st, "dep-0", "stopped", apitypes.DeploymentRequest{})
	createPorts(t, st, "dep-0", 20000, 8)

	err := l.CheckAdmit(ctx, "dep-1", Demand{Ports: 3}, false)
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.InsufficientCapacity {
		t.Fatalf("err = %v, want insufficient_capacity", err)
	}
	if ae.Details["resource"] != "ports" {
		t.Fatalf("resource = %v, want ports", ae.Details["resource"])
	}
	if ae.Details["required"] != int64(3) || ae.Details["available"] != int64(2) {
		t.Fatalf("required/available = %v/%v, want 3/2", ae.Details["required"], ae.Details["available"])
	}
}

func TestCheckAdmit_UpdateExcludesSelf(t *testing.T) {
	l := newTestLedger(t, defaultHost(), defaultCfg(), 50)
	st := l.store
	ctx := context.Background()
	createDep(t, st, "dep-1", "running", budgetSpec(1<<30, 0))
	createDep(t, st, "dep-2", "running", budgetSpec(6<<30, 0))

	// Free = 7.5 GiB - 1 GiB - 6 GiB = 0.5 GiB; updating dep-1 to 1.5 GiB
	// succeeds because dep-1's own 1 GiB is excluded.
	if err := l.CheckAdmit(ctx, "dep-1", Demand{MemoryBytes: 3 << 29}, true); err != nil {
		t.Fatalf("CheckAdmit update excludes self: %v", err)
	}
}

func TestCheckAdmit_WillRunFalseSkipsMemoryAndCPU(t *testing.T) {
	l := newTestLedger(t, defaultHost(), defaultCfg(), 50)
	err := l.CheckAdmit(context.Background(), "dep-1",
		Demand{MemoryBytes: 8 << 30, CPUMillicores: 99999, DiskBytes: 1 << 30}, false)
	if err != nil {
		t.Fatalf("CheckAdmit willRun=false: %v", err)
	}
}

func TestCheckAdmit_DeploymentCountLimit(t *testing.T) {
	cfg := defaultCfg()
	cfg.MaxDeployments = 50
	l := newTestLedger(t, defaultHost(), cfg, 50)
	st := l.store
	ctx := context.Background()
	for i := 0; i < 50; i++ {
		createDep(t, st, fmt.Sprintf("dep-%02d", i), "stopped", apitypes.DeploymentRequest{})
	}

	err := l.CheckAdmit(ctx, "dep-51", Demand{}, false)
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.InsufficientCapacity {
		t.Fatalf("err = %v, want insufficient_capacity", err)
	}
	if ae.Details["resource"] != "deployments" {
		t.Fatalf("resource = %v, want deployments", ae.Details["resource"])
	}
	if ae.Details["required"] != int64(51) || ae.Details["available"] != int64(0) {
		t.Fatalf("required/available = %v/%v, want 51/0", ae.Details["required"], ae.Details["available"])
	}

	// An update of an existing id is not counted twice.
	if err := l.CheckAdmit(ctx, "dep-00", Demand{}, false); err != nil {
		t.Fatalf("CheckAdmit update at limit: %v", err)
	}
}

func TestCheckAdmit_ResourceOrderIsDeterministic(t *testing.T) {
	l := newTestLedger(t, defaultHost(), defaultCfg(), 50)
	err := l.CheckAdmit(context.Background(), "dep-1",
		Demand{MemoryBytes: 8 << 30, DiskBytes: 100 << 30}, true)
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.InsufficientCapacity {
		t.Fatalf("err = %v, want insufficient_capacity", err)
	}
	if ae.Details["resource"] != "disk" {
		t.Fatalf("resource = %v, want disk (checked before memory)", ae.Details["resource"])
	}
}

func TestCheckAdmit_ErrorsUseOnlyCanonicalCodes(t *testing.T) {
	l := newTestLedger(t, defaultHost(), defaultCfg(), 9.9)
	st := l.store
	ctx := context.Background()
	createDep(t, st, "stopped-1", "stopped", volumeSpec(20<<30))
	for i := 0; i < 50; i++ {
		createDep(t, st, fmt.Sprintf("dep-%02d", i), "stopped", apitypes.DeploymentRequest{})
	}

	scenarios := []struct {
		name string
		dep  string
		d    Demand
		run  bool
	}{
		{name: "memory", dep: "new-1", d: Demand{MemoryBytes: 8 << 30}, run: true},
		{name: "cpu", dep: "new-2", d: Demand{CPUMillicores: 99999}, run: true},
		{name: "disk", dep: "new-3", d: Demand{DiskBytes: 100 << 30}, run: false},
		{name: "deployments", dep: "new-4", d: Demand{}, run: false},
		{name: "host_disk_low", dep: "new-5", d: Demand{MemoryBytes: 1 << 30}, run: true},
	}
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			err := l.CheckAdmit(ctx, tc.dep, tc.d, tc.run)
			var ae *apierr.Error
			if !errors.As(err, &ae) {
				t.Fatalf("err = %v, want *apierr.Error", err)
			}
			if ae.Code != apierr.InsufficientCapacity && ae.Code != apierr.HostDiskLow {
				t.Fatalf("code = %q, want insufficient_capacity or host_disk_low", ae.Code)
			}
			if _, ok := apierr.StatusOf(ae.Code); !ok {
				t.Fatalf("StatusOf(%q) missing", ae.Code)
			}
		})
	}
}

func TestCheckAdmit_HostDiskLowRefusesCreateAndStart(t *testing.T) {
	l := newTestLedger(t, defaultHost(), defaultCfg(), 9.9)
	st := l.store
	ctx := context.Background()
	createDep(t, st, "stopped-1", "stopped", apitypes.DeploymentRequest{})

	for _, tc := range []struct {
		name string
		dep  string
		d    Demand
		run  bool
	}{
		{name: "create", dep: "new-1", d: Demand{MemoryBytes: 1 << 30}, run: true},
		{name: "start", dep: "stopped-1", d: Demand{MemoryBytes: 1 << 30}, run: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := l.CheckAdmit(ctx, tc.dep, tc.d, tc.run)
			var ae *apierr.Error
			if !errors.As(err, &ae) {
				t.Fatalf("err = %v, want *apierr.Error", err)
			}
			if ae.Code != apierr.HostDiskLow {
				t.Fatalf("code = %q, want host_disk_low", ae.Code)
			}
			if ae.Status != 409 {
				t.Fatalf("status = %d, want 409", ae.Status)
			}
			if ae.Details["free_percent"] != 9.9 {
				t.Fatalf("free_percent = %v, want 9.9", ae.Details["free_percent"])
			}
			if ae.Details["threshold_percent"] != 10.0 {
				t.Fatalf("threshold_percent = %v, want 10", ae.Details["threshold_percent"])
			}
		})
	}
}

func TestCheckAdmit_HostDiskLowAtExactThresholdIsAllowed(t *testing.T) {
	l := newTestLedger(t, defaultHost(), defaultCfg(), 10.0)
	if err := l.CheckAdmit(context.Background(), "dep-1", Demand{MemoryBytes: 1 << 30}, true); err != nil {
		t.Fatalf("CheckAdmit at exact threshold: %v", err)
	}
}

func TestCheckAdmit_HostDiskLowDoesNotBlockShrinkingUpdate(t *testing.T) {
	l := newTestLedger(t, defaultHost(), defaultCfg(), 9.9)
	st := l.store
	ctx := context.Background()
	createDep(t, st, "dep-1", "running", volumeSpec(2<<30))

	// Shrinking disk (1 GiB < 2 GiB) and keeping memory: no pressure check.
	if err := l.CheckAdmit(ctx, "dep-1", Demand{DiskBytes: 1 << 30}, true); err != nil {
		t.Fatalf("CheckAdmit shrinking update: %v", err)
	}
}

func TestSnapshot_ConcurrentSafe(t *testing.T) {
	l := newTestLedger(t, defaultHost(), defaultCfg(), 50)
	st := l.store
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		createDep(t, st, fmt.Sprintf("dep-%d", i), "running", budgetSpec(1<<30, 0))
	}

	var wg sync.WaitGroup
	errs := make([]error, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = l.Snapshot(ctx)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("goroutine %d: %v", i, err)
		}
	}
}

func TestCheckAdmitTx_TwoGoroutinesOneWins(t *testing.T) {
	l := newTestLedger(t, defaultHost(), defaultCfg(), 50)
	st := l.store
	ctx := context.Background()

	// Free memory = 7.5 GiB; each goroutine wants 7 GiB and creates its
	// deployment in the same transaction as the admission check.
	const n = 2
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			depID := fmt.Sprintf("dep-%d", i)
			spec, err := json.Marshal(budgetSpec(7<<30, 0))
			if err != nil {
				errs[i] = err
				return
			}
			errs[i] = st.WithTx(ctx, func(tx *state.Tx) error {
				if err := l.CheckAdmitTx(ctx, tx, depID, Demand{MemoryBytes: 7 << 30}, true); err != nil {
					return err
				}
				return tx.CreateDeployment(ctx, state.Deployment{
					ID: depID, State: "running", Desired: "running",
					SpecJSON: spec, SpecHash: "h", IDMapIndex: -1,
				})
			})
		}(i)
	}
	wg.Wait()

	wins := 0
	for i, err := range errs {
		if err == nil {
			wins++
			continue
		}
		var ae *apierr.Error
		if !errors.As(err, &ae) || ae.Code != apierr.InsufficientCapacity {
			t.Fatalf("goroutine %d: err = %v, want insufficient_capacity", i, err)
		}
	}
	if wins != 1 {
		t.Fatalf("wins = %d, want exactly 1", wins)
	}
}

func reflectEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	aa := append([]string(nil), a...)
	bb := append([]string(nil), b...)
	sort.Strings(aa)
	sort.Strings(bb)
	for i := range aa {
		if aa[i] != bb[i] {
			return false
		}
	}
	return true
}
