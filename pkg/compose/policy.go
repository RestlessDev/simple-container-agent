// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Violation is one policy violation. Rule is a stable id (the apitypes
// Rule* constants); Path is a dotted path into the compose document.
type Violation struct {
	Rule    string
	Service string
	Path    string
	Message string
}

// Error implements error.
func (v Violation) Error() string {
	return fmt.Sprintf("%s: %s", v.Rule, v.Message)
}

// nameRe matches service/network/volume names (spec §12.3).
var nameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)

// restartRe matches the allowed restart policies.
var restartRe = regexp.MustCompile(`^(no|always|unless-stopped|on-failure(:\d+)?)$`)

// safeSysctls are the only sysctls a tenant may set (spec §12.3).
var safeSysctls = map[string]bool{
	"net.ipv4.ip_unprivileged_port_start": true,
	"net.ipv4.ping_group_range":           true,
}

// safeSecurityOpts are the only security_opts a tenant may set; every
// other value weakens confinement or is unrecognized (spec §12.3).
var safeSecurityOpts = map[string]bool{
	"no-new-privileges": true,
}

// Check applies the compose policy to a parsed project. It is a pure
// function: the same project and policy always produce the same
// violations, sorted by (Service, Rule, Path). nil when OK.
func Check(p *Project, pol Policy) []Violation {
	var vs []Violation
	if len(p.Services) > pol.MaxServices {
		vs = append(vs, Violation{
			Rule:    apitypes.RuleServicesLimit,
			Path:    "services",
			Message: fmt.Sprintf("too many services: %d (max %d)", len(p.Services), pol.MaxServices),
		})
	}
	for _, s := range p.Services {
		vs = append(vs, checkService(s, pol)...)
	}
	for _, n := range p.Networks {
		if n.External {
			vs = append(vs, Violation{
				Rule:    apitypes.RuleNetworkExternal,
				Path:    "networks." + n.Name + ".external",
				Message: "external networks are not allowed",
			})
		}
		if !nameRe.MatchString(n.Name) {
			vs = append(vs, Violation{
				Rule:    apitypes.RuleNameInvalid,
				Path:    "networks." + n.Name,
				Message: fmt.Sprintf("invalid network name %q", n.Name),
			})
		}
	}
	for _, v := range p.Volumes {
		if v.External {
			vs = append(vs, Violation{
				Rule:    apitypes.RuleNetworkExternal,
				Path:    "volumes." + v.Name + ".external",
				Message: "external volumes are not allowed",
			})
		}
		if v.Driver != "" && v.Driver != "local" {
			vs = append(vs, Violation{
				Rule:    apitypes.RuleVolumeDriver,
				Path:    "volumes." + v.Name + ".driver",
				Message: fmt.Sprintf("volume driver %q is not allowed (only local)", v.Driver),
			})
		}
		for k := range v.DriverOpts {
			if k != "size" {
				vs = append(vs, Violation{
					Rule:    apitypes.RuleVolumeDriver,
					Path:    "volumes." + v.Name + ".driver_opts." + k,
					Message: fmt.Sprintf("volume driver option %q is not allowed (only size)", k),
				})
			}
		}
		if !nameRe.MatchString(v.Name) {
			vs = append(vs, Violation{
				Rule:    apitypes.RuleNameInvalid,
				Path:    "volumes." + v.Name,
				Message: fmt.Sprintf("invalid volume name %q", v.Name),
			})
		}
	}
	for _, u := range p.Unsupported {
		if u == "include" {
			vs = append(vs, Violation{
				Rule:    apitypes.RuleExtendsIncludeEnvFile,
				Path:    u,
				Message: "include is not allowed",
			})
			continue
		}
		vs = append(vs, Violation{
			Rule:    apitypes.RuleUnsupportedKey,
			Path:    u,
			Message: fmt.Sprintf("unsupported key %q", u),
		})
	}
	sort.Slice(vs, func(i, j int) bool {
		if vs[i].Service != vs[j].Service {
			return vs[i].Service < vs[j].Service
		}
		if vs[i].Rule != vs[j].Rule {
			return vs[i].Rule < vs[j].Rule
		}
		return vs[i].Path < vs[j].Path
	})
	return vs
}

func checkService(s Service, pol Policy) []Violation {
	var vs []Violation
	svc := s.Name
	path := func(k string) string { return "services." + svc + "." + k }

	if s.Privileged && !pol.AllowPrivileged {
		vs = append(vs, Violation{
			Rule: apitypes.RulePrivileged, Service: svc, Path: path("privileged"),
			Message: "privileged containers are not allowed",
		})
	}
	if s.NetworkMode != "" && s.NetworkMode != "bridge" {
		vs = append(vs, Violation{
			Rule: apitypes.RuleHostNetwork, Service: svc, Path: path("network_mode"),
			Message: fmt.Sprintf("network_mode %q is not allowed (only bridge)", s.NetworkMode),
		})
	}
	for _, f := range []struct{ key, val string }{
		{"pid", s.Pid}, {"ipc", s.Ipc}, {"uts", s.Uts}, {"userns_mode", s.UserNSMode},
		{"cgroup", s.Cgroup}, {"cgroup_parent", s.CgroupParent},
	} {
		if f.val != "" {
			vs = append(vs, Violation{
				Rule: apitypes.RuleHostPidIpc, Service: svc, Path: path(f.key),
				Message: fmt.Sprintf("%s is not allowed", f.key),
			})
		}
	}
	if len(s.Devices) > 0 || len(s.DeviceCgroupRules) > 0 {
		vs = append(vs, Violation{
			Rule: apitypes.RuleDevices, Service: svc, Path: path("devices"),
			Message: "device access is not allowed",
		})
	}
	for _, c := range s.CapAdd {
		norm := strings.TrimPrefix(strings.ToUpper(c), "CAP_")
		if norm == "ALL" || !contains(pol.AllowedCaps, norm) {
			vs = append(vs, Violation{
				Rule: apitypes.RuleCapAdd, Service: svc, Path: path("cap_add"),
				Message: fmt.Sprintf("capability %q is not allowed", c),
			})
		}
	}
	for _, o := range s.SecurityOpt {
		if !safeSecurityOpts[o] {
			vs = append(vs, Violation{
				Rule: apitypes.RuleSecurityOpt, Service: svc, Path: path("security_opt"),
				Message: fmt.Sprintf("security_opt %q is not allowed", o),
			})
		}
	}
	for k := range s.Sysctls {
		if !safeSysctls[k] {
			vs = append(vs, Violation{
				Rule: apitypes.RuleSysctls, Service: svc, Path: path("sysctls"),
				Message: fmt.Sprintf("sysctl %q is not allowed", k),
			})
		}
	}
	if s.Build {
		vs = append(vs, Violation{
			Rule: apitypes.RuleBuild, Service: svc, Path: path("build"),
			Message: "image builds are not allowed",
		})
	}
	for _, u := range s.Unsupported {
		if strings.HasSuffix(u, ".extends") || strings.HasSuffix(u, ".env_file") {
			vs = append(vs, Violation{
				Rule: apitypes.RuleExtendsIncludeEnvFile, Service: svc, Path: u,
				Message: "extends and env_file are not allowed",
			})
			continue
		}
		if strings.HasSuffix(u, ".deploy.replicas") {
			// Guide §12.4: replicas are not supported; the key is
			// ignored and reported as a dry-run warning, not a
			// violation.
			continue
		}
		vs = append(vs, Violation{
			Rule: apitypes.RuleUnsupportedKey, Service: svc, Path: u,
			Message: fmt.Sprintf("unsupported key %q", u),
		})
	}
	if s.Image == "" {
		vs = append(vs, Violation{
			Rule: apitypes.RuleImageRequired, Service: svc, Path: path("image"),
			Message: "service has no image",
		})
	} else {
		if _, err := parseImageRef(s.Image); err != nil {
			vs = append(vs, Violation{
				Rule: apitypes.RuleImageRefInvalid, Service: svc, Path: path("image"),
				Message: fmt.Sprintf("invalid image reference %q", s.Image),
			})
		} else if len(pol.AllowedRegistries) > 0 {
			reg := registryOf(s.Image)
			if !contains(pol.AllowedRegistries, reg) {
				vs = append(vs, Violation{
					Rule: apitypes.RuleRegistryNotAllowed, Service: svc, Path: path("image"),
					Message: fmt.Sprintf("registry %q is not allowed", reg),
				})
			}
		}
	}
	for i, port := range s.Ports {
		if port.Published == 0 {
			continue
		}
		if containsInt(pol.ReservedPorts, port.Published) {
			vs = append(vs, Violation{
				Rule: apitypes.RulePortReserved, Service: svc,
				Path:    fmt.Sprintf("services.%s.ports[%d]", svc, i),
				Message: fmt.Sprintf("port %d is reserved", port.Published),
			})
		}
		if port.Published < 1024 && !pol.AllowPrivilegedPorts {
			vs = append(vs, Violation{
				Rule: apitypes.RulePortPrivileged, Service: svc,
				Path:    fmt.Sprintf("services.%s.ports[%d]", svc, i),
				Message: fmt.Sprintf("port %d is privileged", port.Published),
			})
		}
	}
	if len(s.Ports) > pol.MaxPortsPerService {
		vs = append(vs, Violation{
			Rule: apitypes.RulePortsLimit, Service: svc, Path: path("ports"),
			Message: fmt.Sprintf("too many ports: %d (max %d)", len(s.Ports), pol.MaxPortsPerService),
		})
	}
	for i, v := range s.Volumes {
		if (v.Type == "bind" || isPathSource(v.Source)) && !bindAllowed(v.Source, pol) {
			vs = append(vs, Violation{
				Rule: apitypes.RuleBindMount, Service: svc,
				Path:    fmt.Sprintf("services.%s.volumes[%d]", svc, i),
				Message: "host bind mounts are not allowed",
			})
		}
		if strings.Contains(v.Source, "docker.sock") || strings.Contains(v.Source, "podman.sock") ||
			strings.Contains(v.Target, "docker.sock") || strings.Contains(v.Target, "podman.sock") {
			vs = append(vs, Violation{
				Rule: apitypes.RuleDockerSocket, Service: svc,
				Path:    fmt.Sprintf("services.%s.volumes[%d]", svc, i),
				Message: "the container socket must not be mounted",
			})
		}
	}
	total := 0
	for k, v := range s.Environment {
		total += len(k) + len(v)
	}
	if total > pol.MaxEnvBytes {
		vs = append(vs, Violation{
			Rule: apitypes.RuleEnvTooLarge, Service: svc, Path: path("environment"),
			Message: fmt.Sprintf("environment too large: %d bytes (max %d)", total, pol.MaxEnvBytes),
		})
	}
	if s.ShmSize > 0 {
		mem := s.MemLimit
		if mem <= 0 {
			mem = pol.DefaultMemoryBytes
		}
		switch {
		case s.ShmSize > pol.MaxShmBytes:
			vs = append(vs, Violation{
				Rule: apitypes.RuleShmTooLarge, Service: svc, Path: path("shm_size"),
				Message: fmt.Sprintf("shm_size %d exceeds the limit %d", s.ShmSize, pol.MaxShmBytes),
			})
		case mem > 0 && s.ShmSize > mem:
			vs = append(vs, Violation{
				Rule: apitypes.RuleShmExceedsMemory, Service: svc, Path: path("shm_size"),
				Message: fmt.Sprintf("shm_size %d exceeds the service memory limit %d (shared memory counts against it)", s.ShmSize, mem),
			})
		}
	}
	if s.Restart != "" && !restartRe.MatchString(s.Restart) {
		vs = append(vs, Violation{
			Rule: apitypes.RuleRestartInvalid, Service: svc, Path: path("restart"),
			Message: fmt.Sprintf("invalid restart policy %q", s.Restart),
		})
	}
	if !nameRe.MatchString(s.Name) {
		vs = append(vs, Violation{
			Rule: apitypes.RuleNameInvalid, Service: svc, Path: "services." + s.Name,
			Message: fmt.Sprintf("invalid service name %q", s.Name),
		})
	}
	return vs
}

// bindAllowed reports whether a bind-mount source passes the policy's
// allowlist. Absolute sources must lie under an absolute entry of
// BindMountPaths; relative sources ("./data") are allowed only when
// BindMountPaths contains "." and the path stays inside the project
// directory. "~" sources and the container sockets are never allowed.
func bindAllowed(src string, pol Policy) bool {
	if pol.BindMounts != BindMountsAllowList || src == "" || strings.HasPrefix(src, "~") {
		return false
	}
	clean := path.Clean(strings.ReplaceAll(src, `\`, "/"))
	if !strings.HasPrefix(clean, "/") {
		if clean == ".." || strings.HasPrefix(clean, "../") {
			return false
		}
		return contains(pol.BindMountPaths, ".")
	}
	for _, p := range pol.BindMountPaths {
		if !strings.HasPrefix(p, "/") {
			continue
		}
		p = path.Clean(p)
		if clean == p || p == "/" || strings.HasPrefix(clean, p+"/") {
			return true
		}
	}
	return false
}

// isPathSource reports whether a volume source is a path (bind mount)
// rather than a named volume: it starts with /, . or ~, or contains a
// path separator.
func isPathSource(src string) bool {
	if src == "" {
		return false
	}
	return strings.HasPrefix(src, "/") || strings.HasPrefix(src, ".") ||
		strings.HasPrefix(src, "~") || strings.ContainsAny(src, `/\`)
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func containsInt(list []int, n int) bool {
	for _, v := range list {
		if v == n {
			return true
		}
	}
	return false
}

// imageRefRe matches the name part of an image reference: lowercase
// path components separated by /, each starting with a letter or digit.
var imageRefRe = regexp.MustCompile(`^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$`)

// tagRe matches a tag: word chars, dots, dashes, up to 128 chars.
var tagRe = regexp.MustCompile(`^[\w][\w.-]{0,127}$`)

// digestRe matches a digest: algorithm:hex.
var digestRe = regexp.MustCompile(`^[a-z0-9]+(?:[+._-][a-z0-9]+)*:[a-f0-9]{32,}$`)

// parseImageRef validates an image reference: [registry/]name[:tag][@digest].
// :latest and no tag are allowed (the agent pins the digest at pull
// time). Returns the registry host (docker.io when absent).
func parseImageRef(ref string) (string, error) {
	if ref == "" {
		return "", fmt.Errorf("empty reference")
	}
	name := ref
	if i := strings.IndexByte(name, '@'); i >= 0 {
		if !digestRe.MatchString(name[i+1:]) {
			return "", fmt.Errorf("invalid digest")
		}
		name = name[:i]
	}
	if i := strings.LastIndexByte(name, ':'); i >= 0 && !strings.Contains(name[i+1:], "/") {
		if !tagRe.MatchString(name[i+1:]) {
			return "", fmt.Errorf("invalid tag")
		}
		name = name[:i]
	}
	reg := "docker.io"
	if i := strings.IndexByte(name, '/'); i >= 0 {
		first := name[:i]
		if strings.ContainsAny(first, ".:") || first == "localhost" {
			reg = first
			name = name[i+1:]
		}
	}
	if !imageRefRe.MatchString(name) {
		return "", fmt.Errorf("invalid name")
	}
	return reg, nil
}

// registryOf returns the registry host of an image reference.
func registryOf(ref string) string {
	reg, err := parseImageRef(ref)
	if err != nil {
		return ""
	}
	return reg
}
