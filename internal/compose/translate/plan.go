// SPDX-License-Identifier: Apache-2.0

package translate

import (
	"github.com/RestlessDev/simple-container-agent/internal/compose"
	"github.com/RestlessDev/simple-container-agent/internal/config"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/secret"
)

// Input is everything Translate needs. Ports holds the host ports the
// allocator (task 19) assigned; ResolvedImages maps service name to a
// digest-pinned reference (pull happens before translate).
type Input struct {
	DeploymentID   string
	Revision       int
	Project        *compose.Project
	IDMap          podman.IDMap
	Ports          map[PortKey]int
	HostIP         string // tunnel IP; "" = 0.0.0.0 (dev)
	Limits         ResourceOverrides
	ResolvedImages map[string]string
	CgroupParent   string // e.g. "scagent.slice"
	Defaults       config.DefaultsConfig
	Log            config.LogsConfig
	// Profiles are the CP-requested per-service confinement changes,
	// already checked against the local and fleet gates by the engine.
	Profiles map[string]ServiceProfile
	// Nested configures the nested profile (used when a service has it).
	Nested NestedSettings
	// BuilderAppArmorProfile is the AppArmor profile of services with the
	// builder profile; "" on hosts without AppArmor.
	BuilderAppArmorProfile string
}

// ServiceProfile is one service's confinement relaxations (guide §12.5).
type ServiceProfile struct {
	Nested      bool // profile "nested": run containers inside
	Builder     bool // profile "builder": build images inside
	AllowSetuid bool // no-new-privileges off (implied by Nested)
}

// NestedSettings are the host-side settings of the nested profile.
type NestedSettings struct {
	SeccompProfile  string // "" = Podman default
	AppArmorProfile string // "" = Podman default
	PidsLimit       int64  // used when compose sets no pids_limit
}

// NestedDevices are the host devices a nested service gets: FUSE for
// fuse-overlayfs and TUN for rootless networking (pasta/slirp4netns).
var NestedDevices = []string{"/dev/fuse", "/dev/net/tun"}

// NestedSubIDEnv are the variables telling a nested service which
// container ids it may use as subordinate ids (for /etc/subuid).
const (
	EnvNestedSubIDStart = "SCA_NESTED_SUBID_START"
	EnvNestedSubIDCount = "SCA_NESTED_SUBID_COUNT"
)

// UserNSBlock is the size of one userns block; a nested deployment's
// first block holds the container's own users.
const UserNSBlock = 65536

// PortKey identifies one published container port of one service.
type PortKey struct {
	Service string
	Port    int
	Proto   string // tcp|udp
}

// ResourceOverrides are CP-supplied per-service limits that override
// compose values (nil = no override).
type ResourceOverrides struct {
	MemoryBytes   *int64
	CPUMillicores *int64
	DiskBytes     *int64
}

// Plan is the ordered set of Podman resources to create.
type Plan struct {
	Networks   []podman.NetworkSpec
	Volumes    []podman.VolumeSpec
	Secrets    []SecretPlan
	Containers []ContainerPlan // in START order
}

// SecretPlan is one secret to create. Value is filled by the engine
// from the deployment spec; translate only plans the reference.
type SecretPlan struct {
	Name   string
	Target string // default /run/secrets/<name>
	Mode   uint32
	Value  secret.String
}

// ContainerPlan is one container to create, in start order.
type ContainerPlan struct {
	Spec    podman.ContainerSpec
	Service string
	WaitFor []Dependency
	Hook    *HookRef // filled by the caller (task 22), never by translate
}

// Dependency is one service this container waits for.
type Dependency struct {
	Service   string
	Condition string // service_started|service_healthy|service_completed_successfully
}

// HookRef is a post-deploy hook reference; filled by the caller from
// the deployment spec (task 22), never by translate.
type HookRef struct {
	Kind string
}
