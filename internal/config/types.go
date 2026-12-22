// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/RestlessDev/simple-container-agent/pkg/compose"
)

// ByteSize is a size in bytes. YAML accepts binary units ("512MiB",
// "1GiB", "256KiB", "2TiB", case-insensitive, optional space before the
// unit) or a plain integer (bytes). Decimal units ("MB", "GB") are
// rejected with a hint to use binary units; fractions are rejected.
type ByteSize int64

// Common binary-unit multipliers.
const (
	KiB ByteSize = 1 << 10
	MiB ByteSize = 1 << 20
	GiB ByteSize = 1 << 30
	TiB ByteSize = 1 << 40
)

// UnmarshalYAML implements yaml.Unmarshaler for scalar nodes.
func (b *ByteSize) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: byte size must be a scalar", node.Line)
	}
	v, err := parseByteSize(node.Value)
	if err != nil {
		return fmt.Errorf("line %d: %v", node.Line, err)
	}
	*b = v
	return nil
}

func (b *ByteSize) parse(s string) (err error) {
	v, err := parseByteSize(s)
	if err == nil {
		*b = v
	}
	return err
}

// MarshalYAML emits the value in the most compact binary unit.
func (b ByteSize) MarshalYAML() (any, error) {
	switch {
	case b != 0 && b%TiB == 0:
		return fmt.Sprintf("%dTiB", b/TiB), nil
	case b != 0 && b%GiB == 0:
		return fmt.Sprintf("%dGiB", b/GiB), nil
	case b != 0 && b%MiB == 0:
		return fmt.Sprintf("%dMiB", b/MiB), nil
	case b != 0 && b%KiB == 0:
		return fmt.Sprintf("%dKiB", b/KiB), nil
	default:
		return int64(b), nil
	}
}

func parseByteSize(s string) (ByteSize, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty byte size")
	}
	if s[0] == '-' {
		return 0, fmt.Errorf("negative byte size %q not allowed", s)
	}
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, fmt.Errorf("invalid byte size %q", s)
	}
	num, err := strconv.ParseInt(s[:i], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid byte size %q: %v", s, err)
	}
	rest := strings.TrimSpace(s[i:])
	if rest == "" {
		return ByteSize(num), nil
	}
	unit := strings.ToUpper(rest)
	var mult ByteSize
	switch unit {
	case "B":
		mult = 1
	case "KIB":
		mult = KiB
	case "MIB":
		mult = MiB
	case "GIB":
		mult = GiB
	case "TIB":
		mult = TiB
	default:
		if strings.HasSuffix(unit, "B") && !strings.HasSuffix(unit, "IB") {
			return 0, fmt.Errorf("decimal unit %q not supported, use binary units (KiB, MiB, GiB)", rest)
		}
		return 0, fmt.Errorf("unknown unit %q", rest)
	}
	if num > math.MaxInt64/int64(mult) {
		return 0, fmt.Errorf("byte size %q overflows", s)
	}
	return ByteSize(num) * mult, nil
}

// Duration is a time.Duration that YAML parses with time.ParseDuration
// ("5s", "168h", "500ms").
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler for scalar nodes.
func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: duration must be a scalar", node.Line)
	}
	v, err := time.ParseDuration(strings.TrimSpace(node.Value))
	if err != nil {
		return fmt.Errorf("line %d: invalid duration %q: %v", node.Line, node.Value, err)
	}
	*d = Duration(v)
	return nil
}

func (d *Duration) parse(s string) (err error) {
	v, err := time.ParseDuration(strings.TrimSpace(s))
	if err == nil {
		*d = Duration(v)
	}
	return err
}

// MarshalYAML emits the duration in its string form ("5s", "168h").
func (d Duration) MarshalYAML() (any, error) {
	return time.Duration(d).String(), nil
}

// Config is the full local configuration. Every key is optional; absent
// keys keep their defaults.
type Config struct {
	Agent     AgentConfig     `yaml:"agent"`
	Podman    PodmanConfig    `yaml:"podman"`
	CP        CPConfig        `yaml:"cp"`
	Ports     PortsConfig     `yaml:"ports"`
	Limits    LimitsConfig    `yaml:"limits"`
	Defaults  DefaultsConfig  `yaml:"defaults"`
	Logs      LogsConfig      `yaml:"logs"`
	Features  FeaturesConfig  `yaml:"features"`
	Disk      DiskConfig      `yaml:"disk"`
	Quota     QuotaConfig     `yaml:"quota"`
	Firewall  FirewallConfig  `yaml:"firewall"`
	Wireguard WireguardConfig `yaml:"wireguard"`
	Reconcile ReconcileConfig `yaml:"reconcile"`
	Metrics   MetricsConfig   `yaml:"metrics"`
	Backup    BackupConfig    `yaml:"backup"`
	Nested    NestedConfig    `yaml:"nested"`
	LogLevel  string          `yaml:"-"` // SCA_LOG_LEVEL env only
}

// NestedConfig tunes the nested-containers profile (features.
// nested_containers enables it).
type NestedConfig struct {
	// IDMapBlocks is how many 65,536-id userns blocks a deployment with a
	// nested service gets: block 0 holds the container's own users, the
	// rest are subordinate ids for the containers it starts.
	IDMapBlocks int `yaml:"idmap_blocks"`
	// SeccompProfile is a seccomp JSON file for nested services; empty
	// uses Podman's default profile (which allows mount, unshare, setns
	// and pivot_root to a process holding CAP_SYS_ADMIN).
	SeccompProfile string `yaml:"seccomp_profile"`
	// AppArmorProfile overrides Podman's default AppArmor profile for
	// nested services (e.g. "unconfined" where the default blocks nested
	// mounts); empty keeps the default.
	AppArmorProfile string `yaml:"apparmor_profile"`
}

// CPConfig is the control-plane (registration/fleet) section. Insecure
// is a development-only flag that skips TLS verification of the CP
// server, matching `scagent register --allow-insecure-cp`.
type CPConfig struct {
	Insecure bool `yaml:"insecure"`
}

// AgentConfig is the agent section.
type AgentConfig struct {
	Listen    string `yaml:"listen"`
	APIPort   int    `yaml:"api_port"`
	DataDir   string `yaml:"data_dir"`
	ConfigDir string `yaml:"config_dir"`
	// RuntimeDir holds state that must not survive a reboot (tmpfs); the
	// at-rest data key lives here when features.persist_secrets is false.
	RuntimeDir string `yaml:"runtime_dir"`
}

// PodmanConfig is the podman section.
type PodmanConfig struct {
	Socket string `yaml:"socket"`
}

// PortsConfig is the ports section.
type PortsConfig struct {
	Range       [2]int `yaml:"range"`
	BindAddress string `yaml:"bind_address"`
}

// LimitsConfig is the limits section.
type LimitsConfig struct {
	ReserveMemory            ByteSize         `yaml:"reserve_memory"`
	ReserveCPUMillicores     int              `yaml:"reserve_cpu_millicores"`
	Overcommit               OvercommitConfig `yaml:"overcommit"`
	MaxDeployments           int              `yaml:"max_deployments"`
	MaxPortsPerDeployment    int              `yaml:"max_ports_per_deployment"`
	MaxServicesPerDeployment int              `yaml:"max_services_per_deployment"`
	MaxComposeBytes          ByteSize         `yaml:"max_compose_bytes"`
	// MaxShmBytes caps a service's compose shm_size (0 rejects any).
	MaxShmBytes ByteSize `yaml:"max_shm_bytes"`
	// NestedPidsLimit is the pids limit of a service with the nested
	// profile (nested workloads start many processes).
	NestedPidsLimit int64 `yaml:"nested_pids_limit"`
}

// OvercommitConfig is the overcommit multipliers section.
type OvercommitConfig struct {
	CPU    float64 `yaml:"cpu"`
	Memory float64 `yaml:"memory"`
	Disk   float64 `yaml:"disk"`
}

// DefaultsConfig is the per-service defaults section.
type DefaultsConfig struct {
	ServiceMemory    ByteSize `yaml:"service_memory"`
	ServicePidsLimit int      `yaml:"service_pids_limit"`
	LayerQuota       ByteSize `yaml:"layer_quota"`
	StopTimeout      Duration `yaml:"stop_timeout"`
}

// LogsConfig is the logs section.
type LogsConfig struct {
	MaxSize  ByteSize `yaml:"max_size"`
	MaxFiles int      `yaml:"max_files"`
}

// FeaturesConfig is the features section.
type FeaturesConfig struct {
	Exec           bool `yaml:"exec"`
	IPv6           bool `yaml:"ipv6"`
	PersistSecrets bool `yaml:"persist_secrets"`
	// AllowSetuid lets the CP turn off no-new-privileges for a service
	// (services.<name>.allow_setuid) when the fleet config also enables
	// it: setuid binaries such as sudo then work inside the container.
	AllowSetuid bool `yaml:"allow_setuid"`
	// NestedContainers lets the CP give a service the "nested" profile
	// (Podman inside the container) when the fleet config also enables
	// it. Off by default: it widens the kernel surface reachable from
	// opted-in deployments (see docs/guides/security-model.md).
	NestedContainers bool `yaml:"nested_containers"`
	// ImageBuilds lets the CP give a service the "builder" profile
	// (Buildah inside the container) when the fleet config also enables
	// it. Off by default: it loosens AppArmor for opted-in services.
	ImageBuilds bool `yaml:"image_builds"`
	// HostRestarts lets the fleet config plan restarts of this host for
	// updates that need one (host_restarts, guide §18.6). On by default;
	// nothing restarts until the control plane sends a policy.
	HostRestarts      bool     `yaml:"host_restarts"`
	RegistryAllowlist []string `yaml:"registry_allowlist"`
	CapAddAllowlist   []string `yaml:"cap_add_allowlist"`
}

// defaultCapAddAllowlist is the capability set every container gets
// (spec §12.2); used when features.cap_add_allowlist is empty.
var defaultCapAddAllowlist = []string{
	"CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID",
	"SETPCAP", "NET_BIND_SERVICE", "SYS_CHROOT", "MKNOD", "AUDIT_WRITE", "SETFCAP",
}

// Policy is the compose policy (pkg/compose): the limits the policy
// engine enforces. Derived from Config by Config.Policy.
type Policy = compose.Policy

// Policy derives the compose policy from the configuration. AllowedCaps
// falls back to the default hardening list when the allowlist is empty;
// AllowPrivilegedPorts is always false (no config key); MaxEnvBytes has
// no config key and defaults to 64 KiB; ReservedPorts always includes
// the agent API port, SSH and the WireGuard port.
func (c Config) Policy() Policy {
	caps := c.Features.CapAddAllowlist
	if len(caps) == 0 {
		caps = defaultCapAddAllowlist
	}
	return Policy{
		MaxServices:          c.Limits.MaxServicesPerDeployment,
		MaxPortsPerService:   c.Limits.MaxPortsPerDeployment,
		AllowedCaps:          caps,
		AllowPrivilegedPorts: false,
		AllowedRegistries:    c.Features.RegistryAllowlist,
		MaxEnvBytes:          int(64 * KiB),
		ReservedPorts:        []int{c.Agent.APIPort, 22, 51820},
		MaxShmBytes:          int64(c.Limits.MaxShmBytes),
		DefaultMemoryBytes:   int64(c.Defaults.ServiceMemory),
	}
}

// DiskConfig is the disk section.
type DiskConfig struct {
	LowFreePercent      int    `yaml:"low_free_percent"`
	CriticalFreePercent int    `yaml:"critical_free_percent"`
	PressurePolicy      string `yaml:"pressure_policy"`
}

// QuotaConfig is the disk-quota section (task 27).
type QuotaConfig struct {
	MountPoint    string `yaml:"mount_point"`
	ProjectIDBase int    `yaml:"project_id_base"`
	Required      bool   `yaml:"required"`
}

// ReconcileConfig is the reconciler loop section (task 31).
type ReconcileConfig struct {
	Interval Duration `yaml:"interval"`
}

// FirewallConfig is the firewall section.
type FirewallConfig struct {
	AllowBroadCIDRs bool     `yaml:"allow_broad_cidrs"`
	MinPrefixV4     int      `yaml:"min_prefix_v4"`
	MinPrefixV6     int      `yaml:"min_prefix_v6"`
	AdminSSHCIDRs   []string `yaml:"admin_ssh_cidrs"`
}

// WireguardConfig is the wireguard section.
type WireguardConfig struct {
	DataPath          string   `yaml:"data_path"`
	AllowDirect       bool     `yaml:"allow_direct"`
	Interface         string   `yaml:"interface"`
	ListenPort        int      `yaml:"listen_port"`
	ListenPublic      bool     `yaml:"listen_public"`
	ListenSources     []string `yaml:"listen_sources"`
	ReresolveInterval Duration `yaml:"reresolve_interval"`
}

// BackupConfig is the backup section (guide §16).
type BackupConfig struct {
	// RecoveryPublicKey is an X25519 public key (base64, 32 bytes) added
	// as recipient "recovery" to every backup this agent takes, so an
	// offline recovery key can always unwrap the data key.
	RecoveryPublicKey string `yaml:"recovery_public_key"`
	// StagingDir is where consistency=stop backups stage their parts
	// (each backup uses a private subdirectory); "" = the system temp
	// dir, and no free-space preflight.
	StagingDir string `yaml:"staging_dir"`
	// BandwidthLimit caps upload/download bytes per second (0 = none).
	BandwidthLimit ByteSize `yaml:"bandwidth_limit"`
	// AllowInsecureEndpoint permits plain-http S3 endpoints (MinIO in
	// development). Also set by SCA_BACKUP_ALLOW_INSECURE=1.
	AllowInsecureEndpoint bool `yaml:"allow_insecure_endpoint"`
}

// MetricsConfig is the metrics section.
type MetricsConfig struct {
	SampleInterval Duration `yaml:"sample_interval"`
	Retention      Duration `yaml:"retention"`
}
