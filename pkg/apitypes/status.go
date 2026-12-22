// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"encoding/json"
	"time"
)

// Deployment is the full deployment object (guide §11.1 response, §11.3).
type Deployment struct {
	DeploymentID string                   `json:"deployment_id"`
	State        string                   `json:"state"`
	Revision     int                      `json:"revision"`
	Services     map[string]ServiceStatus `json:"services"`
	// ServicesDown names the services that should be running and are not.
	ServicesDown []string           `json:"services_down,omitempty"`
	Ports        []PortMapping      `json:"ports"`
	Hostnames    []string           `json:"hostnames"`
	Resources    *Resources         `json:"resources,omitempty"`
	Disk         *DiskUsage         `json:"disk,omitempty"`
	PostDeploy   []PostDeployResult `json:"post_deploy,omitempty"`
	Env          map[string]string  `json:"env,omitempty"`
	Labels       map[string]string  `json:"labels,omitempty"`
	Backup       *BackupStatus      `json:"backup,omitempty"`
	LastError    *ErrorDetail       `json:"last_error"` // explicit null when none
	CreatedAt    time.Time          `json:"created_at"`
	UpdatedAt    time.Time          `json:"updated_at"`
}

// ServiceStatus is one service in a Deployment (guide §11.1 response).
type ServiceStatus struct {
	State        string     `json:"state"`
	ContainerID  string     `json:"container_id"`
	Image        string     `json:"image"`
	ImageDigest  string     `json:"image_digest"`
	Health       string     `json:"health,omitempty"`
	RestartCount int        `json:"restart_count"`
	ExitCode     *int       `json:"exit_code"` // explicit null
	OOMKilled    bool       `json:"oom_killed"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
}

// PortMapping is one published port in a Deployment (guide §11.1 response).
type PortMapping struct {
	Service       string   `json:"service"`
	ContainerPort int      `json:"container_port"`
	Protocol      string   `json:"protocol"`
	Kind          string   `json:"kind"`
	HostIP        string   `json:"host_ip"`
	HostPort      int      `json:"host_port"`
	Hostnames     []string `json:"hostnames,omitempty"`
	Groups        []string `json:"groups,omitempty"`
}

// DiskUsage reports used and quota bytes (guide §11.1 response).
type DiskUsage struct {
	UsedBytes  int64 `json:"used_bytes"`
	QuotaBytes int64 `json:"quota_bytes"`
}

// PostDeployResult is one post-deploy outcome (guide §11.1 response).
type PostDeployResult struct {
	Service  string `json:"service"`
	Status   string `json:"status"`
	ExitCode *int   `json:"exit_code"` // explicit null until run
}

// BackupStatus is the per-deployment backup state (guide §11.1 response).
type BackupStatus struct {
	Target       string     `json:"target"`
	Schedule     string     `json:"schedule"`
	LastBackupAt *time.Time `json:"last_backup_at"` // explicit null
}

// DeploymentSummary is one item of GET /deployments (guide §11.3).
type DeploymentSummary struct {
	DeploymentID string            `json:"deployment_id"`
	State        string            `json:"state"`
	Revision     int               `json:"revision"`
	Services     map[string]string `json:"services"` // service -> state
	// ServicesDown names the services that should be running and are not.
	ServicesDown []string          `json:"services_down,omitempty"`
	Ports        []PortMapping     `json:"ports"`
	Hostnames    []string          `json:"hostnames"`
	Labels       map[string]string `json:"labels,omitempty"`
	UpdatedAt    time.Time         `json:"updated_at"`
}

// List is the {items,next} envelope for every list endpoint (guide §9.5).
// next marshals as null when absent; items always marshals as an array
// (never null).
type List[T any] struct {
	Items []T     `json:"items"`
	Next  *string `json:"next"`
}

// MarshalJSON emits [] for a nil Items slice so the envelope never carries
// a null items.
func (l List[T]) MarshalJSON() ([]byte, error) {
	type alias List[T]
	if l.Items == nil {
		l.Items = []T{}
	}
	return json.Marshal(alias(l))
}

// HostnameRow is one row of the hostname table (guide §11.3).
type HostnameRow struct {
	Hostname      string `json:"hostname"`
	DeploymentID  string `json:"deployment_id"`
	Service       string `json:"service"`
	ContainerPort int    `json:"container_port"`
	Protocol      string `json:"protocol"`
	HostIP        string `json:"host_ip"`
	HostPort      int    `json:"host_port"`
}

// DryRunResult is the response of POST /deployments?dry_run=true and
// POST /compose/validate (guide §11.1).
type DryRunResult struct {
	Valid      bool            `json:"valid"`
	Violations []Violation     `json:"violations,omitempty"`
	Normalized json.RawMessage `json:"normalized"`
	Budget     DryRunBudget    `json:"budget"`
	Ports      int             `json:"ports"`
	Warnings   []string        `json:"warnings,omitempty"`
	Capacity   DryRunCapacity  `json:"capacity"`
}

// DryRunBudget is the budget part of DryRunResult.
type DryRunBudget struct {
	MemoryBytes   int64 `json:"memory_bytes"`
	CPUMillicores int64 `json:"cpu_millicores"`
	DiskBytes     int64 `json:"disk_bytes"`
}

// DryRunCapacity is the capacity part of DryRunResult.
type DryRunCapacity struct {
	Fits bool `json:"fits"`
}

// Violation is one policy violation (guide §12.4).
type Violation struct {
	Rule    string `json:"rule"`
	Service string `json:"service,omitempty"`
	Path    string `json:"path"`
	Message string `json:"message"`
}

// Policy rule ids (guide §12.4), spelled exactly.
const (
	RulePrivileged            = "privileged"
	RuleHostNetwork           = "host_network"
	RuleHostPidIpc            = "host_pid_ipc"
	RuleBindMount             = "bind_mount"
	RuleDockerSocket          = "docker_socket"
	RuleDevices               = "devices"
	RuleCapAdd                = "cap_add"
	RuleSecurityOpt           = "security_opt"
	RuleSysctls               = "sysctls"
	RuleBuild                 = "build"
	RuleExtendsIncludeEnvFile = "extends_include_env_file"
	RuleImageRequired         = "image_required"
	RuleImageRefInvalid       = "image_ref_invalid"
	RuleRegistryNotAllowed    = "registry_not_allowed"
	RulePortReserved          = "port_reserved"
	RulePortPrivileged        = "port_privileged"
	RulePortsLimit            = "ports_limit"
	RuleServicesLimit         = "services_limit"
	RuleNetworkExternal       = "network_external"
	RuleVolumeDriver          = "volume_driver"
	RuleNameInvalid           = "name_invalid"
	RuleEnvTooLarge           = "env_too_large"
	RuleUnsupportedKey        = "unsupported_key"
	RuleRestartInvalid        = "restart_invalid"
	RuleShmTooLarge           = "shm_too_large"
	RuleShmExceedsMemory      = "shm_exceeds_memory"
	RuleNestedNotAllowed      = "nested_not_allowed"
	RuleSetuidNotAllowed      = "setuid_not_allowed"
	RuleBuilderNotAllowed     = "builder_not_allowed"
)
