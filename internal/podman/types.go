// SPDX-License-Identifier: Apache-2.0

package podman

import (
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/secret"
)

// RegistryAuth is registry credentials for PullImage. Password is a
// secret.String so it redacts itself in logs and JSON.
type RegistryAuth struct {
	Server   string
	Username string
	Password secret.String
}

// ImageInfo describes one pulled image.
type ImageInfo struct {
	ID          string
	Digest      string
	RepoDigests []string
	Size        int64
}

// PortPublish is one published container port.
type PortPublish struct {
	HostIP        string
	HostPort      int
	ContainerPort int
	Protocol      string // tcp|udp
}

// Mount is one volume/tmpfs/bind mount.
type Mount struct {
	Type     string // volume|tmpfs|bind
	Source   string
	Target   string
	ReadOnly bool
	Options  []string
}

// NetAttach attaches a container to a network.
type NetAttach struct {
	Name    string
	Aliases []string
}

// IDMap maps container UIDs/GIDs 0..Size-1 to HostBase..HostBase+Size-1
// (SPEC-AMENDMENTS A1). Zero means no user-namespace mapping.
type IDMap struct {
	HostBase int
	Size     int
}

// Health is a container healthcheck.
type Health struct {
	Test        []string
	Interval    time.Duration
	Timeout     time.Duration
	StartPeriod time.Duration
	Retries     int
}

// Limits are container resource limits.
type Limits struct {
	MemoryBytes     int64
	MemorySwapBytes int64
	CPUQuotaMicros  int64
	CPUPeriodMicros int64
	CPUShares       int64
	PidsLimit       int64
}

// LogConfig is the container log driver configuration.
type LogConfig struct {
	Driver       string
	MaxSizeBytes int64
	MaxFiles     int
}

// ContainerSpec is everything needed to create one container. It is kept
// complete now even for fields the fake ignores: task 18 fills it and
// task 13 translates it. Adding fields later is fine; renaming is not.
type ContainerSpec struct {
	Name, Image                              string
	Command                                  []string
	Entrypoint                               []string
	Env                                      map[string]string
	SecretEnv                                map[string]string // ENV name -> secret name
	Secrets                                  []SecretMount
	Labels                                   map[string]string
	Networks                                 []NetAttach
	Ports                                    []PortPublish
	Mounts                                   []Mount
	Limits                                   Limits
	CgroupParent, User, WorkingDir, Hostname string
	Init, ReadOnlyRootFS, NoNewPrivileges    bool
	CapDrop, CapAdd                          []string
	IDMap                                    IDMap
	Health                                   *Health
	RestartPolicy                            string // no|always|on-failure|unless-stopped
	RestartRetries                           int
	StopTimeoutSec                           int
	StopSignal                               string
	Log                                      LogConfig
	StorageOpts                              map[string]string
	Sysctls                                  map[string]string
	// The fields below are omitted from the JSON when unset so the spec
	// hash of containers that do not use them is unchanged (no drift,
	// no recreate after an agent upgrade).

	// ShmSizeBytes sizes /dev/shm (0 = Podman's 64 MiB default).
	ShmSizeBytes int64 `json:",omitempty"`
	// Devices are host device paths passed through at the same path
	// (only the nested profile sets them: /dev/fuse, /dev/net/tun).
	Devices []string `json:",omitempty"`
	// Security relaxes LSM/seccomp/masking for the nested profile; nil
	// is Podman's defaults.
	Security *SecurityOpts `json:",omitempty"`
}

// SecurityOpts are the confinement settings the nested profile changes.
type SecurityOpts struct {
	LabelDisable       bool     // SELinux label=disable
	SeccompProfilePath string   // "" = Podman's default profile
	AppArmorProfile    string   // "" = Podman's default profile
	Unmask             []string // masked /proc paths to unmask (e.g. /proc/*)
}

// SecretMount mounts a secret file into a container.
type SecretMount struct {
	Name   string
	Target string
	Mode   uint32
}

// ContainerInfo is the agent's view of one container.
type ContainerInfo struct {
	ID, Name, Image, State string // created|running|paused|exited|stopped|dead
	ExitCode               int
	OOMKilled              bool
	StartedAt, FinishedAt  time.Time
	Health                 string // ""|starting|healthy|unhealthy
	Labels                 map[string]string
	RestartCount           int
	Ports                  []PortPublish
	Networks               []string
	Pid                    int
	CgroupPath             string
}

// NetworkSpec describes a network to create.
type NetworkSpec struct {
	Name       string
	Subnet     string // "" = auto
	Internal   bool
	DNSEnabled bool
	Isolate    bool
	Labels     map[string]string
}

// NetworkInfo describes one network.
type NetworkInfo struct {
	Name      string
	ID        string
	Subnets   []string
	Gateway   string
	Interface string // bridge device, e.g. podman3
	Labels    map[string]string
}

// VolumeSpec describes a volume to create.
type VolumeSpec struct {
	Name    string
	Labels  map[string]string
	Options map[string]string
}

// VolumeInfo describes one volume.
type VolumeInfo struct {
	Name       string
	Mountpoint string
	Labels     map[string]string
}

// SecretInfo describes one secret.
type SecretInfo struct {
	ID        string
	Name      string
	CreatedAt time.Time
}

// LogOptions selects which log lines to return.
type LogOptions struct {
	Follow     bool
	Tail       int // -1 = all
	Since      time.Time
	Until      time.Time
	Timestamps bool
	Stdout     bool
	Stderr     bool
}

// LogLine is one log line.
type LogLine struct {
	Time   time.Time
	Stream string // stdout|stderr
	Text   string
}

// ContainerStats is one stats sample.
type ContainerStats struct {
	Time           time.Time
	CPUTotalNanos  int64
	CPUSystemNanos int64
	MemUsage       int64
	MemLimit       int64
	NetRx          int64
	NetTx          int64
	BlockRead      int64
	BlockWrite     int64
	PIDs           int
}

// ExecSpec describes one exec.
type ExecSpec struct {
	Cmd        []string
	Env        []string
	User       string
	WorkingDir string
	Timeout    time.Duration
	MaxOutput  int
}

// ExecResult is the outcome of one exec.
type ExecResult struct {
	ExitCode  int
	Stdout    []byte
	Stderr    []byte
	Truncated bool
	TimedOut  bool
}

// Event is one container event.
type Event struct {
	Type     string // container|image|network|volume
	Action   string // start|die|stop|create|remove|...
	ID       string
	Name     string
	Labels   map[string]string
	Time     time.Time
	ExitCode int
	// Health is the health status carried by a health_status event
	// ("healthy", "unhealthy", "starting"); empty otherwise.
	Health string
}

// VersionInfo is the podman/libpod version.
type VersionInfo struct {
	Version    string // e.g. "5.0.3"
	APIVersion string // e.g. "5.0.0"
	GoVersion  string
	OS         string
	Arch       string
}
