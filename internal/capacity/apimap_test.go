// SPDX-License-Identifier: Apache-2.0

package capacity

import (
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

func TestToHeartbeat_FieldsFromSnapshot(t *testing.T) {
	snap := Snapshot{
		Total:    Resources{MemoryBytes: 8 << 30, CPUMillicores: 4000, DiskBytes: 100 << 30, Ports: 20000},
		Reserved: Resources{MemoryBytes: 512 << 20, CPUMillicores: 1000, DiskBytes: 10 << 30},
		Committed: Committed{
			RunningMemoryBytes: 1 << 30, RunningCPUMillicores: 1000, RunningDeployments: 1,
			DiskRunningBytes: 2 << 30, DiskStoppedBytes: 1 << 30, Ports: 5,
		},
		Free:        Resources{MemoryBytes: 6 << 30, CPUMillicores: 11000, DiskBytes: 87 << 30, Ports: 19995},
		Deployments: Counts{Total: 2, Running: 1, Stopped: 1, Max: 50},
	}

	hb := snap.ToHeartbeat()
	want := apitypes.HeartbeatCapacity{
		MemoryFreeBytes:   6 << 30,
		CPUFreeMillicores: 11000,
		DiskFreeBytes:     87 << 30,
		PortsFree:         19995,
	}
	if hb != want {
		t.Fatalf("ToHeartbeat() = %+v, want %+v", hb, want)
	}
}
