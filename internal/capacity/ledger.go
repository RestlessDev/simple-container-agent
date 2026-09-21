// SPDX-License-Identifier: Apache-2.0

package capacity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// Host is the host's total capacity (guide §14).
type Host struct {
	MemoryBytes int64
	DiskBytes   int64
	CPUs        int
	PortsTotal  int
}

// Config is the capacity configuration (guide §14 defaults).
type Config struct {
	ReserveMemoryBytes   int64   // default 512 MiB
	ReserveDiskPercent   int64   // default 10
	ReserveCPUMillicores int64   // default 1000
	OvercommitCPU        float64 // default 4.0
	OvercommitMemory     float64 // default 1.0
	OvercommitDisk       float64 // default 1.0
	MaxDeployments       int     // default 50
	DefaultMemoryBytes   int64   // default 512 MiB; 0 = defaults disabled
	DiskLowPercent       float64 // default 10
	DiskCriticalPercent  float64 // default 3
}

// Resources is one capacity slice.
type Resources struct {
	MemoryBytes   int64
	CPUMillicores int64
	DiskBytes     int64
	Ports         int
}

// Committed is what existing deployments use (guide §14.1).
type Committed struct {
	RunningMemoryBytes   int64
	RunningCPUMillicores int64
	RunningDeployments   int
	DiskRunningBytes     int64
	DiskStoppedBytes     int64
	Ports                int
}

// Counts is the deployment census.
type Counts struct {
	Total   int
	Running int
	Stopped int
	Max     int
}

// Snapshot is the full capacity picture (guide §14.1).
type Snapshot struct {
	Total       Resources
	Reserved    Resources
	Committed   Committed
	Free        Resources
	Deployments Counts
}

// Ledger decides whether a new or changed deployment fits on this host.
type Ledger struct {
	store *state.Store
	host  Host
	cfg   Config
	probe DiskProbe
}

// New creates a ledger over the given store, host, config and disk probe.
func New(st *state.Store, h Host, cfg Config, probe DiskProbe) *Ledger {
	return &Ledger{store: st, host: h, cfg: cfg, probe: probe}
}

// Snapshot returns the current capacity picture.
func (l *Ledger) Snapshot(ctx context.Context) (Snapshot, error) {
	var snap Snapshot
	err := l.store.WithTx(ctx, func(tx *state.Tx) error {
		committed, counts, _, err := l.committed(ctx, tx, "")
		if err != nil {
			return err
		}
		snap = l.snapshotFrom(committed, counts)
		return nil
	})
	return snap, err
}

// CheckAdmit checks whether depID with demand d fits, in its own
// transaction. depID's own usage is excluded (updates).
func (l *Ledger) CheckAdmit(ctx context.Context, depID string, d Demand, willRun bool) error {
	return l.store.WithTx(ctx, func(tx *state.Tx) error {
		return l.CheckAdmitTx(ctx, tx, depID, d, willRun)
	})
}

// CheckAdmitTx is CheckAdmit inside the caller's transaction, so the
// check and the subsequent deployment insert cannot race. Never call
// other store methods from inside the callback (single-connection trap).
// Order of checks (deterministic): host_disk_low, deployments, disk,
// ports, memory, cpu.
func (l *Ledger) CheckAdmitTx(ctx context.Context, tx *state.Tx, depID string, d Demand, willRun bool) error {
	dep, err := tx.GetDeployment(ctx, depID)
	exists := err == nil
	if err != nil && !errors.Is(err, state.ErrNotFound) {
		return err
	}
	var cur Demand
	if exists {
		cur, err = l.deploymentDemand(ctx, tx, dep)
		if err != nil {
			return err
		}
	}

	// 1. host_disk_low: refuse creates, starts and growing updates.
	if d.DiskBytes > cur.DiskBytes || d.MemoryBytes > cur.MemoryBytes {
		pct, perr := l.probe.FreePercent(ctx)
		if perr != nil {
			pct = 0 // fail closed
		}
		if pct < l.cfg.DiskLowPercent {
			return apierr.NewCode(apierr.HostDiskLow, "host disk is low").
				WithDetails("free_percent", pct).
				WithDetails("threshold_percent", l.cfg.DiskLowPercent)
		}
	}

	// 2. deployments: only for a new id; an update is not counted twice.
	if !exists {
		total, err := l.countDeployments(ctx, tx)
		if err != nil {
			return err
		}
		if total+1 > l.cfg.MaxDeployments {
			return capErr("deployments", int64(total+1), int64(l.cfg.MaxDeployments-total), nil)
		}
	}

	committed, _, running, err := l.committed(ctx, tx, depID)
	if err != nil {
		return err
	}
	free := l.free(committed)

	// 3. disk.
	if d.DiskBytes > free.DiskBytes {
		return capErr("disk", d.DiskBytes, free.DiskBytes, nil)
	}
	// 4. ports.
	if int64(d.Ports) > int64(free.Ports) {
		return capErr("ports", int64(d.Ports), int64(free.Ports), nil)
	}
	// 5. memory (only if the deployment will run).
	if willRun && d.MemoryBytes > free.MemoryBytes {
		return capErr("memory", d.MemoryBytes, free.MemoryBytes, running)
	}
	// 6. cpu (only if the deployment will run).
	if willRun && d.CPUMillicores > free.CPUMillicores {
		return capErr("cpu", d.CPUMillicores, free.CPUMillicores, running)
	}
	return nil
}

// snapshotFrom assembles a Snapshot from committed usage and counts.
func (l *Ledger) snapshotFrom(committed Committed, counts Counts) Snapshot {
	return Snapshot{
		Total: Resources{
			MemoryBytes:   l.host.MemoryBytes,
			CPUMillicores: int64(l.host.CPUs) * 1000,
			DiskBytes:     l.host.DiskBytes,
			Ports:         l.host.PortsTotal,
		},
		Reserved: Resources{
			MemoryBytes:   l.cfg.ReserveMemoryBytes,
			CPUMillicores: l.cfg.ReserveCPUMillicores,
			DiskBytes:     l.reservedDisk(),
		},
		Committed:   committed,
		Free:        l.free(committed),
		Deployments: counts,
	}
}

// free computes the free slice: overcommit factors are applied once, to
// the total minus reserve, then rounded down; committed is subtracted.
func (l *Ledger) free(committed Committed) Resources {
	return Resources{
		MemoryBytes:   int64(float64(l.host.MemoryBytes-l.cfg.ReserveMemoryBytes)*l.cfg.OvercommitMemory) - committed.RunningMemoryBytes,
		CPUMillicores: int64(float64(int64(l.host.CPUs)*1000-l.cfg.ReserveCPUMillicores)*l.cfg.OvercommitCPU) - committed.RunningCPUMillicores,
		DiskBytes:     int64(float64(l.host.DiskBytes-l.reservedDisk())*l.cfg.OvercommitDisk) - committed.DiskRunningBytes - committed.DiskStoppedBytes,
		Ports:         l.host.PortsTotal - committed.Ports,
	}
}

// reservedDisk is the reserve slice of the data disk.
func (l *Ledger) reservedDisk() int64 {
	return int64(float64(l.host.DiskBytes) * float64(l.cfg.ReserveDiskPercent) / 100)
}

// committed computes usage from the stored desired state (deployment
// specs + desired run state), excluding exclude. It also returns the
// deployment census and the sorted running ids (capped at 50) for the
// running_deployments detail.
func (l *Ledger) committed(ctx context.Context, tx *state.Tx, exclude string) (Committed, Counts, []string, error) {
	deps, err := tx.ListDeployments(ctx, state.DeploymentFilter{})
	if err != nil {
		return Committed{}, Counts{}, nil, err
	}
	var c Committed
	var counts Counts
	counts.Max = l.cfg.MaxDeployments
	var running []string
	for _, dep := range deps {
		if dep.ID == exclude {
			continue
		}
		spec, err := l.specOf(dep)
		if err != nil {
			return Committed{}, Counts{}, nil, err
		}
		svcs, err := tx.ListServices(ctx, dep.ID)
		if err != nil {
			return Committed{}, Counts{}, nil, err
		}
		allocs, err := tx.ListPortAllocations(ctx, dep.ID)
		if err != nil {
			return Committed{}, Counts{}, nil, err
		}
		runningNow := dep.Desired == "running"
		if runningNow {
			mem, cpu := l.specMemoryCPU(spec, svcs)
			c.RunningMemoryBytes += mem
			c.RunningCPUMillicores += cpu
			c.RunningDeployments++
			running = append(running, dep.ID)
		}
		disk := l.specDisk(spec)
		if runningNow {
			c.DiskRunningBytes += disk
		} else {
			c.DiskStoppedBytes += disk
		}
		c.Ports += len(allocs)
		counts.Total++
		if runningNow {
			counts.Running++
		} else {
			counts.Stopped++
		}
	}
	sort.Strings(running)
	if len(running) > 50 {
		running = running[:50]
	}
	return c, counts, running, nil
}

// deploymentDemand is the committed demand of one stored deployment:
// memory and cpu only while running, disk and ports always.
func (l *Ledger) deploymentDemand(ctx context.Context, tx *state.Tx, dep state.Deployment) (Demand, error) {
	spec, err := l.specOf(dep)
	if err != nil {
		return Demand{}, err
	}
	svcs, err := tx.ListServices(ctx, dep.ID)
	if err != nil {
		return Demand{}, err
	}
	allocs, err := tx.ListPortAllocations(ctx, dep.ID)
	if err != nil {
		return Demand{}, err
	}
	var d Demand
	if dep.Desired == "running" {
		d.MemoryBytes, d.CPUMillicores = l.specMemoryCPU(spec, svcs)
	}
	d.DiskBytes = l.specDisk(spec)
	d.Ports = len(allocs)
	return d, nil
}

// specOf unmarshals a stored deployment spec.
func (l *Ledger) specOf(dep state.Deployment) (*apitypes.DeploymentRequest, error) {
	var spec apitypes.DeploymentRequest
	if err := json.Unmarshal(dep.SpecJSON, &spec); err != nil {
		return nil, fmt.Errorf("capacity: spec of %s: %w", dep.ID, err)
	}
	return &spec, nil
}

// specMemoryCPU is the effective memory and cpu of a spec: the stack
// budget when set (0 included), else the per-service overlay, else the
// agent default for memory.
func (l *Ledger) specMemoryCPU(spec *apitypes.DeploymentRequest, svcs []state.Service) (int64, int64) {
	var mem, cpu int64
	if spec.Resources != nil && spec.Resources.MemoryBytes != nil {
		mem = *spec.Resources.MemoryBytes
	} else {
		for _, svc := range svcs {
			if ovr, ok := spec.Services[svc.Name]; ok && ovr.Resources != nil && ovr.Resources.MemoryBytes != nil {
				mem += *ovr.Resources.MemoryBytes
			} else {
				mem += l.cfg.DefaultMemoryBytes
			}
		}
	}
	if spec.Resources != nil && spec.Resources.CPUMillicores != nil {
		cpu = *spec.Resources.CPUMillicores
	} else {
		for _, svc := range svcs {
			if ovr, ok := spec.Services[svc.Name]; ok && ovr.Resources != nil && ovr.Resources.CPUMillicores != nil {
				cpu += *ovr.Resources.CPUMillicores
			}
		}
	}
	return mem, cpu
}

// specDisk is the committed disk of a spec: volume quotas plus layer
// quotas.
func (l *Ledger) specDisk(spec *apitypes.DeploymentRequest) int64 {
	var disk int64
	for _, v := range spec.Volumes {
		if v.QuotaBytes != nil {
			disk += *v.QuotaBytes
		}
	}
	for _, s := range spec.Services {
		if s.Resources != nil && s.Resources.LayerQuotaBytes != nil {
			disk += *s.Resources.LayerQuotaBytes
		}
	}
	return disk
}

// countDeployments returns the number of stored deployments.
func (l *Ledger) countDeployments(ctx context.Context, tx *state.Tx) (int, error) {
	deps, err := tx.ListDeployments(ctx, state.DeploymentFilter{})
	if err != nil {
		return 0, err
	}
	return len(deps), nil
}

// capErr is the single place that builds an insufficient_capacity error,
// so the wire shape is identical for create, start, update and
// backup-snapshot admission.
func capErr(resource string, required, available int64, running []string) *apierr.Error {
	e := apierr.NewCode(apierr.InsufficientCapacity,
		fmt.Sprintf("not enough %s on this host", resource)).
		WithDetails("resource", resource).
		WithDetails("required", required).
		WithDetails("available", available)
	if running != nil {
		e = e.WithDetails("running_deployments", running)
	}
	return e
}
