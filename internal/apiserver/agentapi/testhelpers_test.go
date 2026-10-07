// SPDX-License-Identifier: Apache-2.0

package agentapi

import (
	"context"
	"net/netip"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/capacity"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/wireguard"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// mustAddr parses an IP literal; test-only helper.
func mustAddr(s string) netip.Addr {
	return netip.MustParseAddr(s)
}

// capacitySnapshot is a fixed snapshot for the shape tests.
func capacitySnapshot() capacity.Snapshot {
	return capacity.Snapshot{
		Total:    capacity.Resources{MemoryBytes: 1 << 30, CPUMillicores: 4000, DiskBytes: 100 << 30, Ports: 20000},
		Reserved: capacity.Resources{MemoryBytes: 512 << 20, CPUMillicores: 1000, DiskBytes: 10 << 30},
		Committed: capacity.Committed{
			RunningMemoryBytes: 256 << 20, RunningCPUMillicores: 500, RunningDeployments: 2,
			DiskRunningBytes: 20 << 30, DiskStoppedBytes: 5 << 30, Ports: 3,
		},
		Free:        capacity.Resources{MemoryBytes: 256 << 20, CPUMillicores: 2500, DiskBytes: 65 << 30, Ports: 19997},
		Deployments: capacity.Counts{Total: 3, Running: 2, Stopped: 1, Max: 50},
	}
}

// fakeIdentity implements IdentityInfo.
type fakeIdentity struct {
	agentID string
	pub     apitypes.PublicKeys
	labels  map[string]string
	tunnel  apitypes.TunnelInfo
	host    apitypes.HostFacts
	gen     int64
	started time.Time
}

func (f *fakeIdentity) AgentID() string { return f.agentID }
func (f *fakeIdentity) PublicKeys() apitypes.PublicKeys {
	return f.pub
}
func (f *fakeIdentity) Labels() map[string]string { return f.labels }
func (f *fakeIdentity) Tunnel() apitypes.TunnelInfo {
	return f.tunnel
}
func (f *fakeIdentity) Host() apitypes.HostFacts { return f.host }
func (f *fakeIdentity) AppliedGeneration() int64 { return f.gen }
func (f *fakeIdentity) StartedAt() time.Time     { return f.started }

// fakeCapacity implements CapacitySource.
type fakeCapacity struct {
	snap capacity.Snapshot
	err  error
}

func (f *fakeCapacity) Snapshot(ctx context.Context) (capacity.Snapshot, error) {
	return f.snap, f.err
}

// fakeWG implements WGStatus.
type fakeWG struct {
	st  wireguard.Status
	err error
}

func (f *fakeWG) Status(ctx context.Context) (wireguard.Status, error) {
	return f.st, f.err
}

// fakeHealth implements HealthSource.
type fakeHealth struct {
	h apitypes.Health
}

func (f *fakeHealth) Health(ctx context.Context) apitypes.Health { return f.h }

// fakeAgentLogs implements AgentLogs.
type fakeAgentLogs struct {
	lines []podman.LogLine
	err   error
}

func (f *fakeAgentLogs) Logs(ctx context.Context, id string, o podman.LogOptions) (<-chan podman.LogLine, error) {
	ch := make(chan podman.LogLine)
	go func() {
		defer close(ch)
		for _, l := range f.lines {
			select {
			case ch <- l:
			case <-ctx.Done():
				return
			}
		}
	}()
	return ch, f.err
}

// fakeRotator implements KeyRotator and records the call order.
type fakeRotator struct {
	resp  apitypes.RotateKeyResponse
	err   error
	order []string
}

func (f *fakeRotator) Rotate(ctx context.Context) (apitypes.RotateKeyResponse, func(), error) {
	f.order = append(f.order, "rotate")
	return f.resp, func() { f.order = append(f.order, "swap") }, f.err
}

// fakeDecommissioner implements Decommissioner.
type fakeDecommissioner struct {
	op  apitypes.Operation
	err error
}

func (f *fakeDecommissioner) Decommission(ctx context.Context) (apitypes.Operation, error) {
	return f.op, f.err
}

// fakeUpgrader implements Upgrader.
type fakeUpgrader struct {
	op  apitypes.Operation
	err error
}

func (f *fakeUpgrader) Upgrade(ctx context.Context, req apitypes.UpgradeRequest) (apitypes.Operation, error) {
	return f.op, f.err
}

// fakeFeatures implements FeatureSource. Capabilities are derived from
// the flags, mirroring the production wiring.
type fakeFeatures struct {
	exec     bool
	features []string
	caps     map[string]bool
}

func (f *fakeFeatures) Exec() bool { return f.exec }
func (f *fakeFeatures) Features() []string {
	return f.features
}
func (f *fakeFeatures) Capabilities() map[string]bool {
	caps := map[string]bool{"exec": f.exec}
	for k, v := range f.caps {
		caps[k] = v
	}
	return caps
}
