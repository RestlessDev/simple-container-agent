// SPDX-License-Identifier: Apache-2.0

package compose

// Policy is the input of Check. The agent builds it from its local
// config (internal/config Config.Policy); other users fill it directly.
// The zero value of every optional field is the agent's behaviour (deny).
type Policy struct {
	MaxServices          int
	MaxPortsPerService   int
	AllowedCaps          []string // capabilities cap_add may name (without CAP_)
	AllowPrivilegedPorts bool
	AllowedRegistries    []string // empty: any registry
	MaxEnvBytes          int
	ReservedPorts        []int

	// BindMounts governs host bind mounts. The agent always denies them
	// (BindMountsDeny, the zero value); an edition that runs on the
	// user's own machine may allow paths under BindMountPaths.
	BindMounts     BindMountPolicy
	BindMountPaths []string // absolute host path prefixes, for BindMountsAllowList

	// AllowPrivileged lets `privileged: true` through. Never set by the
	// agent: privileged deployments there use the nested profile, which
	// the control plane requests in the deployment overlay.
	AllowPrivileged bool

	// MaxShmBytes caps a service's shm_size. 0 rejects any shm_size.
	MaxShmBytes int64
	// DefaultMemoryBytes is the memory limit of a service without
	// mem_limit (the agent's defaults.service_memory); shm_size may not
	// exceed the service's limit. 0 = no default limit.
	DefaultMemoryBytes int64
}

// BindMountPolicy says whether host bind mounts are allowed.
type BindMountPolicy int

const (
	// BindMountsDeny rejects every bind mount (rule bind_mount).
	BindMountsDeny BindMountPolicy = iota
	// BindMountsAllowList allows bind mounts whose source is under one
	// of Policy.BindMountPaths.
	BindMountsAllowList
)
