// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/compose-spec/compose-go/v2/loader"
	"github.com/compose-spec/compose-go/v2/types"
	"gopkg.in/yaml.v3"
)

// maxComposeSize is the largest accepted compose document (spec §3.6).
const maxComposeSize = 256 << 10

// projectNameRe validates the CP-supplied project name (spec §5.2).
var projectNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// lineRe extracts the line number from compose-go/yaml error messages.
var lineRe = regexp.MustCompile(`line (\d+)`)

// serviceKeyAllowlist lists the service keys the model represents. Any
// other key is recorded in Service.Unsupported as a dotted path; the
// policy engine (task 17) decides whether it is rejected.
var serviceKeyAllowlist = map[string]bool{
	"image": true, "command": true, "entrypoint": true, "environment": true,
	"ports": true, "expose": true, "volumes": true, "networks": true,
	"depends_on": true, "healthcheck": true, "restart": true, "user": true,
	"working_dir": true, "hostname": true, "cap_add": true, "cap_drop": true,
	"privileged": true, "read_only": true, "init": true, "mem_limit": true,
	"cpus": true, "cpu_shares": true, "pids_limit": true, "labels": true,
	"secrets": true, "stop_grace_period": true, "stop_signal": true,
	"deploy": true, "name": true, "profiles": true,
	// Policy-relevant keys (task 17): modeled so the policy engine can
	// reject them with specific rule ids.
	"network_mode": true, "pid": true, "ipc": true, "uts": true,
	"userns_mode": true, "cgroup": true, "cgroup_parent": true,
	"devices": true, "device_cgroup_rules": true, "security_opt": true,
	"sysctls": true, "build": true,
	// Sized /dev/shm (browser desktops); capped by Policy.MaxShmBytes.
	"shm_size": true,
}

// Parse turns a compose document into the normalized internal model.
// Interpolation resolves ${VAR} from vars only — the agent's own
// environment is never visible. name is the CP-supplied project name
// (it wins over any name: in the document). Document errors are
// *ParseError; messages never include interpolated variable values or
// the document body.
func Parse(ctx context.Context, yaml []byte, vars map[string]string, name string) (*Project, error) {
	if len(yaml) > maxComposeSize {
		return nil, &ParseError{Message: "compose document exceeds the 256 KiB limit", Details: map[string]any{"size": len(yaml)}}
	}
	if !projectNameRe.MatchString(name) {
		return nil, &ParseError{Message: "invalid project name", Details: map[string]any{"name": name}}
	}
	// compose-go may read the working directory (e.g. for .env); point
	// it at an empty temp dir so nothing on the host is ever consulted.
	tmp, err := os.MkdirTemp("", "sca-compose-")
	if err != nil {
		return nil, fmt.Errorf("compose: temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	proj, err := loader.LoadWithContext(ctx, types.ConfigDetails{
		WorkingDir: tmp,
		ConfigFiles: []types.ConfigFile{{
			Filename: "compose.yaml",
			Content:  yaml,
		}},
		Environment: vars,
	}, func(o *loader.Options) {
		o.SkipInclude = true
		o.SkipExtends = true
		o.SkipResolveEnvironment = true
		o.ResolvePaths = false
		o.SetProjectName(name, true)
	})
	if err != nil {
		return nil, composeError(err)
	}
	return convert(proj, yaml)
}

// ParseError is a compose document the parser cannot accept (malformed
// YAML, an interpolation error, an over-size document, a bad project
// name). The agent maps it to 400 invalid_compose with Details as the
// error details.
type ParseError struct {
	Message string
	// Line is the 1-based line of the problem when compose-go reports
	// one (0 otherwise); it is also in Details["line"].
	Line    int
	Details map[string]any
}

// Error implements error.
func (e *ParseError) Error() string { return e.Message }

// composeError wraps a compose-go error into a *ParseError carrying the
// first line number found in the message.
func composeError(err error) error {
	msg := err.Error()
	pe := &ParseError{Message: msg}
	if m := lineRe.FindStringSubmatch(msg); len(m) == 2 {
		if n, perr := strconv.Atoi(m[1]); perr == nil {
			pe.Line = n
			pe.Details = map[string]any{"line": n}
		}
	}
	return pe
}

// convert maps a compose-go project onto the internal model.
func convert(p *types.Project, raw []byte) (*Project, error) {
	out := &Project{Name: p.Name}
	unsupported := unsupportedKeys(raw)

	for _, n := range sortedKeys(p.Services) {
		out.Services = append(out.Services, convertService(n, p.Services[n], unsupported[n]))
	}
	needsDefault := false
	for _, s := range out.Services {
		if len(s.Networks) == 0 {
			needsDefault = true
			break
		}
	}
	for _, n := range sortedKeys(p.Networks) {
		nc := p.Networks[n]
		out.Networks = append(out.Networks, Network{
			Name:       n,
			Internal:   nc.Internal,
			External:   bool(nc.External),
			Driver:     nc.Driver,
			DriverOpts: map[string]string(nc.DriverOpts),
			Labels:     map[string]string(nc.Labels),
		})
	}
	if needsDefault {
		out.Networks = append(out.Networks, Network{Name: "default"})
	}
	sort.Slice(out.Networks, func(i, j int) bool { return out.Networks[i].Name < out.Networks[j].Name })
	for _, n := range sortedKeys(p.Volumes) {
		vc := p.Volumes[n]
		out.Volumes = append(out.Volumes, Volume{
			Name:       n,
			External:   bool(vc.External),
			Driver:     vc.Driver,
			DriverOpts: map[string]string(vc.DriverOpts),
			Labels:     map[string]string(vc.Labels),
		})
	}
	for _, n := range sortedKeys(p.Secrets) {
		sc := p.Secrets[n]
		out.Secrets = append(out.Secrets, SecretRef{
			Name:     n,
			External: bool(sc.External),
			File:     sc.File,
		})
	}
	out.Unsupported = topLevelUnsupported(raw)
	return out, nil
}

// topLevelUnsupported returns dotted paths of top-level keys the model
// does not represent (e.g. "include"). "configs" is a known key (spec
// §12.3 allows inline content) but is not modeled yet, so it is not
// flagged.
func topLevelUnsupported(raw []byte) []string {
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	var out []string
	for k := range doc {
		switch k {
		case "name", "services", "networks", "volumes", "secrets", "configs":
			continue
		}
		if strings.HasPrefix(k, "x-") {
			continue
		}
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func convertService(name string, s types.ServiceConfig, unsupported []string) Service {
	out := Service{
		Name:            name,
		Image:           s.Image,
		Command:         []string(s.Command),
		Entrypoint:      []string(s.Entrypoint),
		Environment:     convertEnv(s.Environment),
		Restart:         s.Restart,
		User:            s.User,
		WorkingDir:      s.WorkingDir,
		Hostname:        s.Hostname,
		CapAdd:          s.CapAdd,
		CapDrop:         s.CapDrop,
		Privileged:      s.Privileged,
		ReadOnly:        s.ReadOnly,
		Init:            s.Init,
		CPUShares:       s.CPUShares,
		Labels:          map[string]string(s.Labels),
		StopGracePeriod: time.Duration(derefDuration(s.StopGracePeriod)),
		StopSignal:      s.StopSignal,
		NetworkMode:     s.NetworkMode,
		Pid:             s.Pid,
		Ipc:             s.Ipc,
		Uts:             s.Uts,
		UserNSMode:      s.UserNSMode,
		Cgroup:          s.Cgroup,
		CgroupParent:    s.CgroupParent,
		SecurityOpt:     s.SecurityOpt,
		Sysctls:         map[string]string(s.Sysctls),
		Build:           s.Build != nil,
		ShmSize:         int64(s.ShmSize),
		Unsupported:     unsupported,
	}
	for _, d := range s.Devices {
		out.Devices = append(out.Devices, d.Source)
	}
	out.DeviceCgroupRules = s.DeviceCgroupRules
	for _, p := range s.Ports {
		proto := p.Protocol
		if proto == "" {
			proto = "tcp"
		}
		published := 0
		if p.Published != "" {
			if n, err := strconv.Atoi(p.Published); err == nil {
				published = n
			}
		}
		out.Ports = append(out.Ports, Port{Target: int(p.Target), Published: published, Protocol: proto})
	}
	for _, e := range s.Expose {
		portStr := strings.SplitN(e, "/", 2)[0]
		if n, err := strconv.Atoi(portStr); err == nil {
			out.Expose = append(out.Expose, n)
		}
	}
	for _, v := range s.Volumes {
		out.Volumes = append(out.Volumes, ServiceVolume{
			Type:     v.Type,
			Source:   v.Source,
			Target:   v.Target,
			ReadOnly: v.ReadOnly,
		})
	}
	out.Networks = make(map[string]ServiceNet, len(s.Networks))
	for n, nc := range s.Networks {
		var aliases []string
		if nc != nil {
			aliases = nc.Aliases
		}
		out.Networks[n] = ServiceNet{Aliases: aliases}
	}
	out.DependsOn = make(map[string]Condition, len(s.DependsOn))
	for dep, dc := range s.DependsOn {
		cond := dc.Condition
		if cond == "" {
			cond = string(ConditionStarted)
		}
		out.DependsOn[dep] = Condition(cond)
	}
	if s.HealthCheck != nil {
		h := &Health{Test: []string(s.HealthCheck.Test)}
		if s.HealthCheck.Interval != nil {
			h.Interval = time.Duration(*s.HealthCheck.Interval)
		}
		if s.HealthCheck.Timeout != nil {
			h.Timeout = time.Duration(*s.HealthCheck.Timeout)
		}
		if s.HealthCheck.StartPeriod != nil {
			h.StartPeriod = time.Duration(*s.HealthCheck.StartPeriod)
		}
		if s.HealthCheck.Retries != nil {
			// #nosec G115 -- retries is a small count, never overflows int.
			h.Retries = int(*s.HealthCheck.Retries)
		}
		out.Healthcheck = h
	}
	// deploy.resources.limits.{memory,cpus,pids} is an alias of
	// mem_limit/cpus/pids_limit; compose-go already rejects conflicts.
	out.MemLimit = int64(s.MemLimit)
	out.CPUs = float64(s.CPUS)
	out.PidsLimit = s.PidsLimit
	if s.Deploy != nil && s.Deploy.Resources.Limits != nil {
		l := s.Deploy.Resources.Limits
		if out.MemLimit == 0 {
			out.MemLimit = int64(l.MemoryBytes)
		}
		if out.CPUs == 0 {
			out.CPUs = float64(l.NanoCPUs.Value())
		}
		if out.PidsLimit == 0 {
			out.PidsLimit = l.Pids
		}
	}
	for _, sec := range s.Secrets {
		out.Secrets = append(out.Secrets, ServiceSecret{
			Source: sec.Source,
			Target: sec.Target,
			// #nosec G115 -- file modes are 0o777 at most.
			Mode: uint32(derefFileMode(sec.Mode)),
		})
	}
	return out
}

func convertEnv(env types.MappingWithEquals) map[string]string {
	out := make(map[string]string, len(env))
	for k, v := range env {
		if v != nil {
			out[k] = *v
		}
	}
	return out
}

func derefDuration(d *types.Duration) time.Duration {
	if d == nil {
		return 0
	}
	return time.Duration(*d)
}

func derefFileMode(m *types.FileMode) int64 {
	if m == nil {
		return 0
	}
	return int64(*m)
}

// unsupportedKeys decodes the raw document and returns, per service, the
// dotted paths of keys the model does not represent.
func unsupportedKeys(raw []byte) map[string][]string {
	out := map[string][]string{}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return out
	}
	services, ok := doc["services"].(map[string]any)
	if !ok {
		return out
	}
	for svc, cfg := range services {
		sc, ok := cfg.(map[string]any)
		if !ok {
			continue
		}
		var paths []string
		for k, v := range sc {
			if serviceKeyAllowlist[k] {
				if k == "deploy" {
					paths = append(paths, unsupportedDeploy(v, "services."+svc+".deploy")...)
				}
				continue
			}
			paths = append(paths, "services."+svc+"."+k)
		}
		sort.Strings(paths)
		out[svc] = paths
	}
	return out
}

// unsupportedDeploy records deploy subkeys the model does not represent
// (only deploy.resources.limits.{memory,cpus,pids} is modeled).
func unsupportedDeploy(v any, prefix string) []string {
	var out []string
	d, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	for k, vv := range d {
		if k == "resources" {
			r, ok := vv.(map[string]any)
			if !ok {
				continue
			}
			for rk, rv := range r {
				if rk == "limits" {
					l, ok := rv.(map[string]any)
					if !ok {
						continue
					}
					for lk := range l {
						if lk != "memory" && lk != "cpus" && lk != "pids" {
							out = append(out, prefix+".resources.limits."+lk)
						}
					}
					continue
				}
				if rk == "reservations" {
					// Reservations are not modeled at all: record
					// every subkey.
					l, ok := rv.(map[string]any)
					if !ok {
						continue
					}
					for lk := range l {
						out = append(out, prefix+".resources.reservations."+lk)
					}
					continue
				}
				out = append(out, prefix+".resources."+rk)
			}
			continue
		}
		out = append(out, prefix+"."+k)
	}
	sort.Strings(out)
	return out
}

// sortedKeys returns the map keys in sorted order.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
