// SPDX-License-Identifier: Apache-2.0

package compose

import "time"

// Project is the normalized compose model the rest of the agent works
// with. It is deliberately small: later tasks never touch compose-go
// types directly. All slices are sorted by name for determinism.
type Project struct {
	Name     string      `json:"name"`
	Services []Service   `json:"services"`
	Networks []Network   `json:"networks"`
	Volumes  []Volume    `json:"volumes"`
	Secrets  []SecretRef `json:"secrets"`
	// Unsupported holds dotted paths of top-level keys the parser saw
	// but the model does not represent (e.g. "include").
	Unsupported []string `json:"unsupported,omitempty"`
}

// Service is one compose service (one container).
type Service struct {
	Name            string                `json:"name"`
	Image           string                `json:"image"`
	Command         []string              `json:"command,omitempty"`
	Entrypoint      []string              `json:"entrypoint,omitempty"`
	Environment     map[string]string     `json:"environment,omitempty"`
	Ports           []Port                `json:"ports,omitempty"`
	Expose          []int                 `json:"expose,omitempty"`
	Volumes         []ServiceVolume       `json:"volumes,omitempty"`
	Networks        map[string]ServiceNet `json:"networks,omitempty"`
	DependsOn       map[string]Condition  `json:"depends_on,omitempty"`
	Healthcheck     *Health               `json:"healthcheck,omitempty"`
	Restart         string                `json:"restart,omitempty"`
	User            string                `json:"user,omitempty"`
	WorkingDir      string                `json:"working_dir,omitempty"`
	Hostname        string                `json:"hostname,omitempty"`
	CapAdd          []string              `json:"cap_add,omitempty"`
	CapDrop         []string              `json:"cap_drop,omitempty"`
	Privileged      bool                  `json:"privileged,omitempty"`
	ReadOnly        bool                  `json:"read_only,omitempty"`
	Init            *bool                 `json:"init,omitempty"`
	MemLimit        int64                 `json:"mem_limit,omitempty"`
	CPUs            float64               `json:"cpus,omitempty"`
	CPUShares       int64                 `json:"cpu_shares,omitempty"`
	PidsLimit       int64                 `json:"pids_limit,omitempty"`
	ShmSize         int64                 `json:"shm_size,omitempty"` // bytes; 0 = runtime default (64 MiB)
	Labels          map[string]string     `json:"labels,omitempty"`
	Secrets         []ServiceSecret       `json:"secrets,omitempty"`
	StopGracePeriod time.Duration         `json:"stop_grace_period,omitempty"`
	StopSignal      string                `json:"stop_signal,omitempty"`
	// Policy-relevant fields (task 17): the parser records them so the
	// policy engine can reject them with specific rule ids.
	NetworkMode       string            `json:"network_mode,omitempty"`
	Pid               string            `json:"pid,omitempty"`
	Ipc               string            `json:"ipc,omitempty"`
	Uts               string            `json:"uts,omitempty"`
	UserNSMode        string            `json:"userns_mode,omitempty"`
	Cgroup            string            `json:"cgroup,omitempty"`
	CgroupParent      string            `json:"cgroup_parent,omitempty"`
	Devices           []string          `json:"devices,omitempty"`
	DeviceCgroupRules []string          `json:"device_cgroup_rules,omitempty"`
	SecurityOpt       []string          `json:"security_opt,omitempty"`
	Sysctls           map[string]string `json:"sysctls,omitempty"`
	Build             bool              `json:"build,omitempty"`
	// Unsupported holds dotted paths of keys the parser saw but the
	// model does not represent (e.g. services.web.devices). The policy
	// engine (task 17) decides whether each is rejected.
	Unsupported []string `json:"unsupported,omitempty"`
}

// Port is one published container port. Published is the host port the
// CP requested (0 = the agent allocates one, spec §5.2); the policy
// engine checks it against reserved/privileged ports. Ranges are
// expanded into individual ports by the parser.
type Port struct {
	Target    int    `json:"target"`
	Published int    `json:"published,omitempty"`
	Protocol  string `json:"protocol"` // tcp|udp
}

// ServiceVolume is one volume mount of a service.
type ServiceVolume struct {
	Type     string `json:"type"` // volume|bind|tmpfs
	Source   string `json:"source,omitempty"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

// ServiceNet is a service's attachment to one network.
type ServiceNet struct {
	Aliases []string `json:"aliases,omitempty"`
}

// Condition is a depends_on condition.
type Condition string

// Supported depends_on conditions.
const (
	ConditionStarted               Condition = "service_started"
	ConditionHealthy               Condition = "service_healthy"
	ConditionCompletedSuccessfully Condition = "service_completed_successfully"
)

// Health is a service healthcheck.
type Health struct {
	Test        []string      `json:"test"`
	Interval    time.Duration `json:"interval"`
	Timeout     time.Duration `json:"timeout"`
	StartPeriod time.Duration `json:"start_period"`
	Retries     int           `json:"retries"`
}

// ServiceSecret is a service's reference to a compose-level secret.
type ServiceSecret struct {
	Source string `json:"source"`
	Target string `json:"target,omitempty"`
	Mode   uint32 `json:"mode,omitempty"`
}

// Network is a stack-scoped network.
type Network struct {
	Name       string            `json:"name"`
	Internal   bool              `json:"internal,omitempty"`
	External   bool              `json:"external,omitempty"`
	Driver     string            `json:"driver,omitempty"`
	DriverOpts map[string]string `json:"driver_opts,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
}

// Volume is a named volume.
type Volume struct {
	Name       string            `json:"name"`
	External   bool              `json:"external,omitempty"`
	Driver     string            `json:"driver,omitempty"`
	DriverOpts map[string]string `json:"driver_opts,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
}

// SecretRef is a compose-level secret declaration. Values come from the
// CP (sealed); File/External markers are recorded for the policy engine.
type SecretRef struct {
	Name     string `json:"name"`
	External bool   `json:"external,omitempty"`
	File     string `json:"file,omitempty"`
}
