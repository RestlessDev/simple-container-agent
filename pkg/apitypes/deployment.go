// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"encoding/json"
	"fmt"
	"strings"
)

// DeploymentRequest is the body of POST /deployments and PUT
// /deployments/{id} (guide §11.1).
type DeploymentRequest struct {
	DeploymentID string                    `json:"deployment_id"`
	Compose      string                    `json:"compose,omitempty"`
	Env          map[string]string         `json:"env,omitempty"`
	EnvSecret    *EnvSecret                `json:"env_secret,omitempty"`
	RegistryAuth []RegistryAuth            `json:"registry_auth,omitempty"`
	Resources    *Resources                `json:"resources,omitempty"`
	Services     map[string]ServiceOverlay `json:"services,omitempty"`
	Volumes      map[string]VolumeOverlay  `json:"volumes,omitempty"`
	Hostnames    []string                  `json:"hostnames,omitempty"`
	Network      *NetworkSettings          `json:"network,omitempty"`
	PostDeploy   []PostDeployStep          `json:"post_deploy,omitempty"`
	Backup       *BackupSettings           `json:"backup,omitempty"`
	Start        *bool                     `json:"start,omitempty"`
	Labels       map[string]string         `json:"labels,omitempty"`
	RestoreFrom  *RestoreFrom              `json:"restore_from,omitempty"`
	Overrides    *RestoreOverrides         `json:"overrides,omitempty"`
}

// ComposeValidateRequest is the body of POST /compose/validate (guide
// §11.1 dry run).
type ComposeValidateRequest struct {
	Compose string            `json:"compose"`
	Env     map[string]string `json:"env,omitempty"`
}

// RegistryAuth is one sealed registry credential (guide §11.1).
type RegistryAuth struct {
	Server string      `json:"server"`
	Sealed SealedValue `json:"sealed"`
}

// DeploymentPatch is the JSON Merge Patch body of PATCH /deployments/{id}
// (guide §11.5). It is decoded as map[string]json.RawMessage into a typed
// struct that records presence and null-ness per allowed top-level key: a
// nil pointer means the key is absent, a non-nil RawMessage of "null" is an
// explicit null (delete), anything else is the replacement value. A key
// that is valid in a PUT body but not in the PATCH table (for example
// compose, network, post_deploy, start) is rejected with a *PatchKeyError
// with UsePUT set; an unknown key is rejected with UsePUT unset.
type DeploymentPatch struct {
	Resources *json.RawMessage `json:"resources"`
	Services  *json.RawMessage `json:"services"`
	Hostnames *json.RawMessage `json:"hostnames"`
	Labels    *json.RawMessage `json:"labels"`
	Backup    *json.RawMessage `json:"backup"`
	Volumes   *json.RawMessage `json:"volumes"`
	Env       *json.RawMessage `json:"env"`
}

// patchAllowed lists the top-level keys PATCH accepts (guide §11.5).
var patchAllowed = map[string]bool{
	"resources": true, "services": true, "hostnames": true,
	"labels": true, "backup": true, "volumes": true, "env": true,
}

// patchPutOnly lists keys valid in a PUT body but not in the PATCH table.
var patchPutOnly = map[string]bool{
	"deployment_id": true, "compose": true, "env_secret": true,
	"registry_auth": true, "network": true, "post_deploy": true,
	"start": true, "restore_from": true, "overrides": true,
}

// PatchKeyError reports a top-level PATCH key that is not in the allowed
// table. UsePUT is true when the key is valid in a PUT body (the caller
// answers 400 invalid_request with details.parameter = Key and a "use PUT"
// hint); false means the key is unknown (400 invalid_body).
type PatchKeyError struct {
	Key    string
	UsePUT bool
}

// Error implements error.
func (e *PatchKeyError) Error() string {
	if e.UsePUT {
		return fmt.Sprintf("apitypes: patch key %q is not patchable, use PUT", e.Key)
	}
	return fmt.Sprintf("apitypes: unknown patch key %q", e.Key)
}

// UnmarshalJSON records presence and null-ness per allowed key and rejects
// keys outside the PATCH table.
func (p *DeploymentPatch) UnmarshalJSON(b []byte) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	for k := range m {
		if !patchAllowed[k] {
			if patchPutOnly[k] {
				return &PatchKeyError{Key: k, UsePUT: true}
			}
			return &PatchKeyError{Key: k}
		}
	}
	*p = DeploymentPatch{}
	for k, v := range m {
		raw := append(json.RawMessage(nil), v...)
		switch k {
		case "resources":
			p.Resources = &raw
		case "services":
			p.Services = &raw
		case "hostnames":
			p.Hostnames = &raw
		case "labels":
			p.Labels = &raw
		case "backup":
			p.Backup = &raw
		case "volumes":
			p.Volumes = &raw
		case "env":
			p.Env = &raw
		}
	}
	return nil
}

// HostnamesRequest is the body of PUT /deployments/{id}/hostnames
// (guide §11.5).
type HostnamesRequest struct {
	Hostnames []string                           `json:"hostnames,omitempty"`
	Services  map[string]HostnamesServiceOverlay `json:"services,omitempty"`
}

// HostnamesServiceOverlay is one service entry in HostnamesRequest.
type HostnamesServiceOverlay struct {
	Ports []PortHostnames `json:"ports,omitempty"`
}

// PortHostnames is one port entry in HostnamesRequest.
type PortHostnames struct {
	ContainerPort int      `json:"container_port"`
	Protocol      string   `json:"protocol"`
	Hostnames     []string `json:"hostnames,omitempty"`
}

// RedeployRequest is the body of POST /deployments/{id}/redeploy
// (guide §11.4).
type RedeployRequest struct {
	Pull *bool `json:"pull,omitempty"` // default true
}

// StopRequest is the body of POST /deployments/{id}/stop (guide §11.4).
type StopRequest struct {
	TimeoutS *int `json:"timeout_s,omitempty"` // max 300
}

// ExecRequest is the body of POST /deployments/{id}/exec (guide §11.6).
type ExecRequest struct {
	Service        string   `json:"service"`
	Cmd            []string `json:"cmd"`
	TimeoutS       *int     `json:"timeout_s,omitempty"`
	MaxOutputBytes *int     `json:"max_output_bytes,omitempty"`
}

// ExecResult is the exec operation result (guide §11.6).
type ExecResult struct {
	ExitCode  int    `json:"exit_code"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	Truncated bool   `json:"truncated"`
	TimedOut  bool   `json:"timed_out"`
}

// DeleteRemoved counts what a delete removed (guide §11.4).
type DeleteRemoved struct {
	Containers int `json:"containers"`
	Networks   int `json:"networks"`
	Volumes    int `json:"volumes"`
	Secrets    int `json:"secrets"`
	Images     int `json:"images"`
}

// DeleteKept lists volumes kept by a non-purging delete (guide §11.4).
type DeleteKept struct {
	Volumes []string `json:"volumes"`
}

// DeleteResult is the delete operation result (guide §9.3, §11.4).
type DeleteResult struct {
	FreedBytes int64         `json:"freed_bytes"`
	Removed    DeleteRemoved `json:"removed"`
	Kept       *DeleteKept   `json:"kept,omitempty"`
}

// ValidationError reports every problem found by Validate.
type ValidationError struct {
	Fields []FieldError
}

// FieldError is one validation problem with its JSON path.
type FieldError struct {
	Path string
	Msg  string
}

// Error implements error.
func (e *ValidationError) Error() string {
	var sb strings.Builder
	for i, f := range e.Fields {
		if i > 0 {
			sb.WriteString("; ")
		}
		fmt.Fprintf(&sb, "%s: %s", f.Path, f.Msg)
	}
	return sb.String()
}

func (e *ValidationError) add(path, msg string) {
	e.Fields = append(e.Fields, FieldError{Path: path, Msg: msg})
}

// Validate checks the whole request and returns a *ValidationError listing
// every problem with exact JSON paths.
func (r *DeploymentRequest) Validate() error {
	var ve ValidationError

	if !IDPattern.MatchString(r.DeploymentID) {
		ve.add("deployment_id", "must match ^[a-z0-9][a-z0-9-]{0,62}$")
	}
	if r.Compose == "" && r.RestoreFrom == nil {
		ve.add("compose", "required unless restore_from is given")
	}
	if r.Compose != "" && r.RestoreFrom != nil {
		ve.add("restore_from", "restore_from is used instead of compose; exactly one of compose/restore_from may be set")
	}
	if r.Overrides != nil && r.RestoreFrom == nil {
		ve.add("overrides", "only valid together with restore_from")
	}
	if len(r.Compose) > MaxComposeBytes {
		ve.add("compose", fmt.Sprintf("must be <= %d bytes", MaxComposeBytes))
	}
	if len(r.Services) > MaxServicesPerDeployment {
		ve.add("services", fmt.Sprintf("at most %d services", MaxServicesPerDeployment))
	}
	if r.portCount() > MaxPortsPerDeployment {
		ve.add("services", fmt.Sprintf("at most %d published ports", MaxPortsPerDeployment))
	}
	if r.Resources != nil {
		if r.Resources.MemoryBytes != nil && *r.Resources.MemoryBytes <= 0 {
			ve.add("resources.memory_bytes", "must be > 0")
		}
		if r.Resources.CPUMillicores != nil && *r.Resources.CPUMillicores <= 0 {
			ve.add("resources.cpu_millicores", "must be > 0")
		}
		if r.Resources.DiskQuotaBytes != nil && *r.Resources.DiskQuotaBytes <= 0 {
			ve.add("resources.disk_quota_bytes", "must be > 0")
		}
	}
	if r.Network != nil && r.Network.Egress != "" && r.Network.Egress != "internet" && r.Network.Egress != "none" {
		ve.add("network.egress", "must be internet or none")
	}
	if r.Backup != nil && r.Backup.Consistency != "stop" && r.Backup.Consistency != "hooks" && r.Backup.Consistency != "live" {
		ve.add("backup.consistency", "must be stop, hooks or live")
	}
	for name, svc := range r.Services {
		if !NamePattern.MatchString(name) {
			ve.add("services."+name, "must match ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$")
		}
		if svc.Resources != nil {
			base := "services." + name + ".resources"
			if svc.Resources.MemoryBytes != nil && *svc.Resources.MemoryBytes <= 0 {
				ve.add(base+".memory_bytes", "must be > 0")
			}
			if svc.Resources.CPUMillicores != nil && *svc.Resources.CPUMillicores <= 0 {
				ve.add(base+".cpu_millicores", "must be > 0")
			}
			if svc.Resources.LayerQuotaBytes != nil && *svc.Resources.LayerQuotaBytes <= 0 {
				ve.add(base+".layer_quota_bytes", "must be > 0")
			}
		}
		switch svc.Profile {
		case ProfileDefault, ProfileNested, ProfileBuilder:
		default:
			ve.add("services."+name+".profile", `must be "", "nested" or "builder"`)
		}
		if h := svc.BackupHooks; h != nil {
			base := "services." + name + ".backup_hooks"
			if len(h.Pre) == 0 && len(h.Post) == 0 {
				ve.add(base, "needs pre or post")
			}
			for _, argv := range [][]string{h.Pre, h.Post} {
				if len(argv) > 0 && argv[0] == "" {
					ve.add(base, "argv[0] must not be empty")
				}
			}
			if h.TimeoutS != nil && (*h.TimeoutS < 1 || *h.TimeoutS > MaxBackupHookTimeoutS) {
				ve.add(base+".timeout_s", fmt.Sprintf("must be within 1..%d", MaxBackupHookTimeoutS))
			}
		}
		seen := map[[2]any]bool{}
		for i, p := range svc.Ports {
			base := fmt.Sprintf("services.%s.ports[%d]", name, i)
			if p.ContainerPort < 1 || p.ContainerPort > 65535 {
				ve.add(base+".container_port", "must be within 1..65535")
			}
			if p.Protocol != "tcp" && p.Protocol != "udp" {
				ve.add(base+".protocol", "must be tcp or udp")
			}
			if p.Kind != "http" && p.Kind != "tcp" && p.Kind != "udp" {
				ve.add(base+".kind", "must be http, tcp or udp")
			}
			key := [2]any{p.ContainerPort, p.Protocol}
			if seen[key] {
				ve.add(base, "duplicate (container_port, protocol)")
			}
			seen[key] = true
		}
	}
	for name, v := range r.Volumes {
		if !NamePattern.MatchString(name) {
			ve.add("volumes."+name, "must match ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$")
		}
		if v.QuotaBytes != nil && *v.QuotaBytes <= 0 {
			ve.add("volumes."+name+".quota_bytes", "must be > 0")
		}
	}
	for i, h := range r.Hostnames {
		if !ValidHostname(h) {
			ve.add(fmt.Sprintf("hostnames[%d]", i), "invalid hostname")
		}
	}
	for i, step := range r.PostDeploy {
		base := fmt.Sprintf("post_deploy[%d]", i)
		if step.Service == "" {
			ve.add(base+".service", "required")
		}
		if step.Script == "" {
			ve.add(base+".script", "required")
		}
		if step.TimeoutS != nil && (*step.TimeoutS <= 0 || *step.TimeoutS > PostDeployMaxTimeoutS) {
			ve.add(base+".timeout_s", fmt.Sprintf("must be within 1..%d", PostDeployMaxTimeoutS))
		}
		if step.OnFailure != "fail_deployment" && step.OnFailure != "ignore" {
			ve.add(base+".on_failure", "must be fail_deployment or ignore")
		}
		if step.Run != "" && step.Run != "once" && step.Run != "every_start" {
			ve.add(base+".run", "must be once or every_start")
		}
	}
	for k := range r.Env {
		if !EnvNamePattern.MatchString(k) {
			ve.add("env."+k, "must match ^[A-Za-z_][A-Za-z0-9_]*$")
		}
	}
	if len(r.Labels) > MaxLabels {
		ve.add("labels", fmt.Sprintf("at most %d labels", MaxLabels))
	}
	for k, v := range r.Labels {
		if len(k) > 63 {
			ve.add("labels."+k, "key must be <= 63 chars")
		}
		if len(v) > 253 {
			ve.add("labels."+k, "value must be <= 253 chars")
		}
	}
	if r.RestoreFrom != nil {
		if r.RestoreFrom.Target == "" {
			ve.add("restore_from.target", "required")
		}
		if !IsBackupID(r.RestoreFrom.BackupID) {
			ve.add("restore_from.backup_id", "invalid backup id")
		}
		if r.RestoreFrom.SealedKey.IsZero() {
			ve.add("restore_from.sealed_key", "required")
		}
	}
	if len(ve.Fields) == 0 {
		return nil
	}
	return &ve
}

// portCount returns the total number of published ports across services.
func (r *DeploymentRequest) portCount() int {
	n := 0
	for _, svc := range r.Services {
		n += len(svc.Ports)
	}
	return n
}
