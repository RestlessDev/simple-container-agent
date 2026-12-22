// SPDX-License-Identifier: Apache-2.0

package apitypes

// Resources is the stack budget (guide §11.1).
type Resources struct {
	MemoryBytes    *int64 `json:"memory_bytes,omitempty"`
	CPUMillicores  *int64 `json:"cpu_millicores,omitempty"`
	DiskQuotaBytes *int64 `json:"disk_quota_bytes,omitempty"`
}

// ServiceResources is the per-service resource overlay (guide §11.1).
type ServiceResources struct {
	MemoryBytes     *int64 `json:"memory_bytes,omitempty"`
	CPUMillicores   *int64 `json:"cpu_millicores,omitempty"`
	CPUShares       *int64 `json:"cpu_shares,omitempty"`
	PidsLimit       *int64 `json:"pids_limit,omitempty"`
	LayerQuotaBytes *int64 `json:"layer_quota_bytes,omitempty"`
}

// ServiceOverlay is the per-service overlay (guide §11.1).
type ServiceOverlay struct {
	Resources *ServiceResources `json:"resources,omitempty"`
	Ports     []PortSpec        `json:"ports,omitempty"`
	// Profile selects a confinement profile: "" (default hardening) or
	// "nested" (run containers inside this one) or "builder" (build
	// images inside this one with Buildah); guide §12.5. They need the
	// local and fleet nested_containers / image_builds features.
	Profile string `json:"profile,omitempty"`
	// AllowSetuid turns off no-new-privileges for this service so setuid
	// binaries (sudo) work; needs the local and fleet allow_setuid
	// features (guide §12.5).
	AllowSetuid *bool `json:"allow_setuid,omitempty"`
	// BackupHooks run around a consistency: hooks backup (guide §16.3).
	BackupHooks *BackupHooks `json:"backup_hooks,omitempty"`
}

// Confinement profiles (guide §12.5).
const (
	ProfileDefault = ""
	ProfileNested  = "nested"
	ProfileBuilder = "builder"
)

// BackupHooks are commands run in a service around a consistency: hooks
// backup (guide §16.3): pre before the volumes are read (for example a
// database dump into a volume), post after (always, even when the
// backup failed). Each is an argv run with exec (no shell unless the
// argv names one).
type BackupHooks struct {
	Pre      []string `json:"pre,omitempty"`
	Post     []string `json:"post,omitempty"`
	TimeoutS *int     `json:"timeout_s,omitempty"` // per hook; default 300, max 3600
}

// Backup hook timeouts (guide §16.3).
const (
	DefaultBackupHookTimeoutS = 300
	MaxBackupHookTimeoutS     = 3600
)

// PortSpec is one published port request (guide §11.1).
type PortSpec struct {
	ContainerPort int       `json:"container_port"`
	Protocol      string    `json:"protocol"` // tcp|udp
	Kind          string    `json:"kind"`     // http|tcp|udp
	Hostnames     []string  `json:"hostnames,omitempty"`
	Groups        *[]string `json:"groups,omitempty"` // nil = default ["default"]; [] = no access
}

// VolumeOverlay is the per-volume overlay (guide §11.1).
type VolumeOverlay struct {
	QuotaBytes *int64 `json:"quota_bytes,omitempty"`
}

// NetworkSettings is the network overlay (guide §11.1).
type NetworkSettings struct {
	Egress string `json:"egress,omitempty"` // internet|none
}

// PostDeployStep is one post-deploy script (guide §11.2).
type PostDeployStep struct {
	Service   string `json:"service"`
	Script    string `json:"script"`
	TimeoutS  *int   `json:"timeout_s,omitempty"` // default 120, max 900
	OnFailure string `json:"on_failure"`          // fail_deployment|ignore
	Run       string `json:"run,omitempty"`       // once|every_start; default once
}

// BackupSettings is the per-deployment backup schedule (guide §11.1,
// §16.4).
type BackupSettings struct {
	Target      string `json:"target"`
	Schedule    string `json:"schedule"`
	Retain      int    `json:"retain"`
	Consistency string `json:"consistency"` // stop|hooks|live
}

// RestoreFrom creates a deployment from a backup instead of compose
// (guide §16.6).
type RestoreFrom struct {
	Target             string      `json:"target"`
	BackupID           string      `json:"backup_id"`
	SourceDeploymentID string      `json:"source_deployment_id"`
	SealedKey          SealedValue `json:"sealed_key"`
}

// RestoreOverrides limits what may be overridden on restore (guide §16.6).
type RestoreOverrides struct {
	Hostnames []string          `json:"hostnames,omitempty"`
	Resources *Resources        `json:"resources,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
}
