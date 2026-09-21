// SPDX-License-Identifier: Apache-2.0

package capacity

import (
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// ToAPI maps the snapshot onto the exact guide §14.1 shape; the HTTP
// endpoint just marshals it.
func (s Snapshot) ToAPI() apitypes.Capacity {
	return apitypes.Capacity{
		Total: apitypes.CapacityTotal{
			MemoryBytes:   s.Total.MemoryBytes,
			CPUMillicores: s.Total.CPUMillicores,
			DiskBytes:     s.Total.DiskBytes,
			Ports:         s.Total.Ports,
		},
		Reserved: apitypes.CapacityReserved{
			MemoryBytes:   s.Reserved.MemoryBytes,
			CPUMillicores: s.Reserved.CPUMillicores,
			DiskBytes:     s.Reserved.DiskBytes,
		},
		Committed: apitypes.CapacityCommitted{
			Running: apitypes.CapacityCommittedRunning{
				MemoryBytes:   s.Committed.RunningMemoryBytes,
				CPUMillicores: s.Committed.RunningCPUMillicores,
				Deployments:   s.Committed.RunningDeployments,
			},
			Disk: apitypes.CapacityCommittedDisk{
				RunningBytes: s.Committed.DiskRunningBytes,
				StoppedBytes: s.Committed.DiskStoppedBytes,
			},
			Ports: s.Committed.Ports,
		},
		Free: apitypes.CapacityFree{
			MemoryBytes:   s.Free.MemoryBytes,
			CPUMillicores: s.Free.CPUMillicores,
			DiskBytes:     s.Free.DiskBytes,
			Ports:         s.Free.Ports,
		},
		Deployments: apitypes.CapacityDeployments{
			Total:   s.Deployments.Total,
			Running: s.Deployments.Running,
			Stopped: s.Deployments.Stopped,
			Max:     s.Deployments.Max,
		},
	}
}

// ToHeartbeat maps the snapshot onto the capacity summary of a heartbeat
// (guide §5.3).
func (s Snapshot) ToHeartbeat() apitypes.HeartbeatCapacity {
	return apitypes.HeartbeatCapacity{
		MemoryFreeBytes:   s.Free.MemoryBytes,
		CPUFreeMillicores: s.Free.CPUMillicores,
		DiskFreeBytes:     s.Free.DiskBytes,
		PortsFree:         s.Free.Ports,
	}
}
