// SPDX-License-Identifier: Apache-2.0

package http

import (
	"strconv"

	"github.com/RestlessDev/simple-container-agent/internal/podman"
)

// buildSpecGenerator converts a podman.ContainerSpec into the libpod
// SpecGenerator JSON (map[string]any so json.Marshal sorts keys and
// omits nothing we did not set). It is pure and deterministic; golden
// tests pin the output. Empty optional fields are omitted — no
// "cap_add": null.
//
// Field names follow libpod's specgen.SpecGenerator; verify against the
// recorded fixtures and the integration test in the VM (see doc.go).
func buildSpecGenerator(s podman.ContainerSpec) map[string]any {
	g := map[string]any{}
	if s.Name != "" {
		g["name"] = s.Name
	}
	if s.Image != "" {
		g["image"] = s.Image
	}
	if len(s.Command) > 0 {
		g["command"] = s.Command
	}
	if len(s.Entrypoint) > 0 {
		g["entrypoint"] = s.Entrypoint
	}
	if len(s.Env) > 0 {
		g["env"] = s.Env
	}
	if len(s.Labels) > 0 {
		g["labels"] = s.Labels
	}
	if s.StopSignal != "" {
		g["stop_signal"] = s.StopSignal
	}
	if s.StopTimeoutSec > 0 {
		g["stop_timeout"] = s.StopTimeoutSec
	}
	if s.RestartPolicy != "" {
		g["restart_policy"] = s.RestartPolicy
	}
	if s.RestartRetries > 0 {
		g["restart_tries"] = s.RestartRetries
	}
	g["netns"] = map[string]any{"nsmode": "bridge"}
	if len(s.Networks) > 0 {
		nets := map[string]any{}
		for _, na := range s.Networks {
			entry := map[string]any{}
			if len(na.Aliases) > 0 {
				entry["aliases"] = na.Aliases
			}
			nets[na.Name] = entry
		}
		g["networks"] = nets
	}
	if len(s.Ports) > 0 {
		pms := make([]any, 0, len(s.Ports))
		for _, p := range s.Ports {
			pms = append(pms, map[string]any{
				"container_port": p.ContainerPort,
				"host_port":      p.HostPort,
				"host_ip":        p.HostIP,
				"protocol":       p.Protocol,
			})
		}
		g["portmappings"] = pms
	}
	var vols, mounts []any
	for _, m := range s.Mounts {
		switch m.Type {
		case "volume":
			// libpod's pecAPI containers/create parses structured mounts from
			// the `mounts` key; the legacy `volumes` key is a map[string]string
			// and is not accepted as an array. Sending {Name,Dest} there made
			// podman ignore/mis-parse the mount, and the container then failed
			// at start ("wrong fs type, bad option" on an empty source).
			mo := map[string]any{"Type": "volume", "Source": m.Source, "Destination": m.Target}
			if m.ReadOnly {
				mo["ReadOnly"] = true
			}
			if len(m.Options) > 0 {
				mo["Options"] = m.Options
			}
			mounts = append(mounts, mo)
			// Also register the volume name in `volumes` for libpod to resolve
			// it as a named volume on start.
			vols = append(vols, map[string]any{"Name": m.Source, "Dest": m.Target})
		case "tmpfs", "bind":
			mo := map[string]any{"Type": m.Type, "Source": m.Source, "Destination": m.Target}
			if m.ReadOnly {
				mo["ReadOnly"] = true
			}
			if len(m.Options) > 0 {
				mo["Options"] = m.Options
			}
			mounts = append(mounts, mo)
		}
	}
	if len(vols) > 0 {
		g["volumes"] = vols
	}
	if len(mounts) > 0 {
		g["mounts"] = mounts
	}
	if len(s.CapDrop) > 0 {
		g["cap_drop"] = s.CapDrop
	}
	if len(s.CapAdd) > 0 {
		g["cap_add"] = s.CapAdd
	}
	if s.NoNewPrivileges {
		g["no_new_privileges"] = true
	}
	if s.User != "" {
		g["user"] = s.User
	}
	if s.WorkingDir != "" {
		g["work_dir"] = s.WorkingDir
	}
	if s.Hostname != "" {
		g["hostname"] = s.Hostname
	}
	if s.Init {
		g["init"] = true
	}
	if s.ReadOnlyRootFS {
		g["read_only_filesystem"] = true
	}
	if s.CgroupParent != "" {
		g["cgroup_parent"] = s.CgroupParent
	}
	if s.Limits != (podman.Limits{}) {
		rl := map[string]any{}
		if s.Limits.MemoryBytes > 0 {
			mem := map[string]any{"limit": s.Limits.MemoryBytes}
			if s.Limits.MemorySwapBytes > 0 {
				mem["swap"] = s.Limits.MemorySwapBytes
			}
			rl["memory"] = mem
		}
		if s.Limits.CPUShares > 0 || s.Limits.CPUQuotaMicros > 0 || s.Limits.CPUPeriodMicros > 0 {
			cpu := map[string]any{}
			if s.Limits.CPUShares > 0 {
				cpu["shares"] = s.Limits.CPUShares
			}
			if s.Limits.CPUQuotaMicros > 0 {
				cpu["quota"] = s.Limits.CPUQuotaMicros
			}
			if s.Limits.CPUPeriodMicros > 0 {
				cpu["period"] = s.Limits.CPUPeriodMicros
			}
			rl["cpu"] = cpu
		}
		if s.Limits.PidsLimit > 0 {
			rl["pids"] = map[string]any{"limit": s.Limits.PidsLimit}
		}
		g["resource_limits"] = rl
	}
	if s.Health != nil {
		g["healthconfig"] = map[string]any{
			"Test":        s.Health.Test,
			"Interval":    int64(s.Health.Interval),
			"Timeout":     int64(s.Health.Timeout),
			"StartPeriod": int64(s.Health.StartPeriod),
			"Retries":     s.Health.Retries,
		}
	}
	if s.Log.Driver != "" {
		lc := map[string]any{"driver": s.Log.Driver}
		if s.Log.MaxSizeBytes > 0 {
			lc["options"] = map[string]any{"max-size": strconv.FormatInt(s.Log.MaxSizeBytes, 10)}
		}
		g["log_configuration"] = lc
	}
	if len(s.SecretEnv) > 0 {
		g["secret_env"] = s.SecretEnv
	}
	if len(s.Secrets) > 0 {
		secs := make([]any, 0, len(s.Secrets))
		for _, sc := range s.Secrets {
			sec := map[string]any{"source": sc.Name, "target": sc.Target}
			if sc.Mode != 0 {
				sec["mode"] = sc.Mode
			}
			secs = append(secs, sec)
		}
		g["secrets"] = secs
	}
	if s.IDMap.Size > 0 {
		g["userns"] = map[string]any{"nsmode": "private"}
		idm := []any{map[string]any{"container_id": 0, "host_id": s.IDMap.HostBase, "size": s.IDMap.Size}}
		g["idmappings"] = map[string]any{"UIDMap": idm, "GIDMap": idm}
	}
	if len(s.StorageOpts) > 0 {
		g["storage_opts"] = s.StorageOpts
	}
	if len(s.Sysctls) > 0 {
		g["sysctl"] = s.Sysctls
	}
	return g
}
