// SPDX-License-Identifier: Apache-2.0

package apitypes

// Capacity is the response of GET /agent/capacity (guide §14.1).
type Capacity struct {
	Total       CapacityTotal       `json:"total"`
	Reserved    CapacityReserved    `json:"reserved"`
	Committed   CapacityCommitted   `json:"committed"`
	Free        CapacityFree        `json:"free"`
	Deployments CapacityDeployments `json:"deployments"`
}

// CapacityTotal is the total part of Capacity.
type CapacityTotal struct {
	MemoryBytes   int64 `json:"memory_bytes"`
	CPUMillicores int64 `json:"cpu_millicores"`
	DiskBytes     int64 `json:"disk_bytes"`
	Ports         int   `json:"ports"`
}

// CapacityReserved is the reserved part of Capacity.
type CapacityReserved struct {
	MemoryBytes   int64 `json:"memory_bytes"`
	CPUMillicores int64 `json:"cpu_millicores"`
	DiskBytes     int64 `json:"disk_bytes"`
}

// CapacityCommitted is the committed part of Capacity.
type CapacityCommitted struct {
	Running CapacityCommittedRunning `json:"running"`
	Disk    CapacityCommittedDisk    `json:"disk"`
	Ports   int                      `json:"ports"`
}

// CapacityCommittedRunning is the running part of CapacityCommitted.
type CapacityCommittedRunning struct {
	MemoryBytes   int64 `json:"memory_bytes"`
	CPUMillicores int64 `json:"cpu_millicores"`
	Deployments   int   `json:"deployments"`
}

// CapacityCommittedDisk is the disk part of CapacityCommitted.
type CapacityCommittedDisk struct {
	RunningBytes int64 `json:"running_bytes"`
	StoppedBytes int64 `json:"stopped_bytes"`
}

// CapacityFree is the free part of Capacity.
type CapacityFree struct {
	MemoryBytes   int64 `json:"memory_bytes"`
	CPUMillicores int64 `json:"cpu_millicores"`
	DiskBytes     int64 `json:"disk_bytes"`
	Ports         int   `json:"ports"`
}

// CapacityDeployments is the deployments part of Capacity.
type CapacityDeployments struct {
	Total   int `json:"total"`
	Running int `json:"running"`
	Stopped int `json:"stopped"`
	Max     int `json:"max"`
}
