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
	Labels          map[string]string     `json:"labels,omitempty"`
	Secrets         []ServiceSecret       `json:"secrets,omitempty"`
	StopGracePeriod time.Duration         `json:"stop_grace_period,omitempty"`
	StopSignal      string                `json:"stop_signal,omitempty"`
	// Unsupported holds dotted paths of keys the parser saw but the
	// model does not represent (e.g. services.web.devices). The policy
	// engine (task 17) decides whether each is rejected.
	Unsupported []string `json:"unsupported,omitempty"`
}

// Port is one published container port. Host port and host IP are
// ignored: the agent allocates them (spec §5.2). Ranges are expanded
// into individual ports by the parser.
type Port struct {
	Target   int    `json:"target"`
	Protocol string `json:"protocol"` // tcp|udp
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
	Name     string            `json:"name"`
	Internal bool              `json:"internal,omitempty"`
	Labels   map[string]string `json:"labels,omitempty"`
}

// Volume is a named volume.
type Volume struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels,omitempty"`
}

// SecretRef is a compose-level secret declaration. Values come from the
// CP (sealed); File/External markers are recorded for the policy engine.
type SecretRef struct {
	Name     string `json:"name"`
	External bool   `json:"external,omitempty"`
	File     string `json:"file,omitempty"`
}
