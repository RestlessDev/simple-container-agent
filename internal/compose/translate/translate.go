// SPDX-License-Identifier: Apache-2.0

package translate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/compose"
	"github.com/RestlessDev/simple-container-agent/internal/config"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Resource labels (spec §12.1).
const (
	LabelManaged    = "scagent.managed"
	LabelDeployment = "scagent.deployment"
	LabelService    = "scagent.service"
	LabelRevision   = "scagent.revision"
	LabelSpecHash   = "scagent.spec-hash"
)

// DefaultCapAddBack is the minimal capability set added back after
// cap_drop: ALL (spec §12.2): NET_BIND_SERVICE for images that bind low
// ports, and the chown/setuid set many official images need at start.
var DefaultCapAddBack = []string{
	"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID", "NET_BIND_SERVICE",
}

// cpuPeriodMicros is the fixed CPU period (µs) used for quota
// conversion; cpus: 1.5 -> quota 150000.
const cpuPeriodMicros = 100000

// minCPUQuotaMicros is the kernel's minimum quota.
const minCPUQuotaMicros = 1000

// defaultStopTimeoutSec is the stop timeout when compose does not set
// stop_grace_period.
const defaultStopTimeoutSec = 10

// Translate converts a policy-approved project into an ordered Plan.
func Translate(in Input) (*Plan, error) {
	if !apitypes.IDPattern.MatchString(in.DeploymentID) {
		return nil, fmt.Errorf("translate: invalid deployment id %q", in.DeploymentID)
	}
	if in.Project == nil {
		return nil, fmt.Errorf("translate: nil project")
	}
	order, err := orderServices(in.Project)
	if err != nil {
		return nil, err
	}
	if err := checkHealthyDeps(in.Project); err != nil {
		return nil, err
	}
	plan := &Plan{}
	dep := in.DeploymentID

	// Networks, sorted by name.
	networks := append([]compose.Network{}, in.Project.Networks...)
	sort.Slice(networks, func(i, j int) bool { return networks[i].Name < networks[j].Name })
	netNames := map[string]bool{}
	for _, nc := range networks {
		netNames[nc.Name] = true
		plan.Networks = append(plan.Networks, podman.NetworkSpec{
			Name:       networkName(dep, nc.Name),
			Internal:   nc.Internal,
			DNSEnabled: true,
			Labels:     baseLabels(dep, "", in.Revision),
		})
	}
	// A service without explicit networks attaches to the implicit
	// "default" network (see Spec.Networks below); make sure that network
	// is in the plan so it is created explicitly and survives restart.
	usesDefault := false
	for _, svc := range in.Project.Services {
		if len(svc.Networks) == 0 {
			usesDefault = true
			break
		}
	}
	if usesDefault && !netNames["default"] {
		plan.Networks = append(plan.Networks, podman.NetworkSpec{
			Name:       networkName(dep, "default"),
			DNSEnabled: true,
			Labels:     baseLabels(dep, "", in.Revision),
		})
	}

	// Named volumes, sorted by name.
	volumes := append([]compose.Volume{}, in.Project.Volumes...)
	sort.Slice(volumes, func(i, j int) bool { return volumes[i].Name < volumes[j].Name })
	for _, vc := range volumes {
		plan.Volumes = append(plan.Volumes, podman.VolumeSpec{
			Name:    volumeName(dep, vc.Name),
			Labels:  baseLabels(dep, "", in.Revision),
			Options: quotaOptions(in.Limits.DiskBytes),
		})
	}

	// Secrets referenced by services, sorted by name.
	secretSet := map[string]bool{}
	for _, s := range in.Project.Services {
		for _, sec := range s.Secrets {
			secretSet[sec.Source] = true
		}
	}
	for _, name := range sortedKeys(secretSet) {
		plan.Secrets = append(plan.Secrets, SecretPlan{
			Name:   secretName(dep, name),
			Target: "/run/secrets/" + name,
		})
	}

	// Containers in start order.
	for _, svcName := range order {
		svc := serviceByName(in.Project, svcName)
		cp, err := buildContainer(in, svc)
		if err != nil {
			return nil, err
		}
		plan.Containers = append(plan.Containers, *cp)
	}

	// Anonymous volumes discovered while building containers, sorted.
	anon := map[string]bool{}
	for _, c := range plan.Containers {
		for _, m := range c.Spec.Mounts {
			if m.Type == "volume" && strings.HasPrefix(m.Source, "scagent-"+dep+"-") && strings.Contains(m.Source, "-anon-") {
				anon[m.Source] = true
			}
		}
	}
	for _, name := range sortedKeys(anon) {
		plan.Volumes = append(plan.Volumes, podman.VolumeSpec{
			Name:    name,
			Labels:  baseLabels(dep, "", in.Revision),
			Options: quotaOptions(in.Limits.DiskBytes),
		})
	}
	sort.Slice(plan.Volumes, func(i, j int) bool { return plan.Volumes[i].Name < plan.Volumes[j].Name })
	return plan, nil
}

// buildContainer builds one ContainerPlan for a service.
func buildContainer(in Input, svc compose.Service) (*ContainerPlan, error) {
	dep := in.DeploymentID
	img, ok := in.ResolvedImages[svc.Name]
	if !ok {
		return nil, fmt.Errorf("translate: no resolved image for service %q", svc.Name)
	}
	labels := baseLabels(dep, svc.Name, in.Revision)
	spec := podman.ContainerSpec{
		Name:            containerName(dep, svc.Name),
		Image:           img,
		Command:         svc.Command,
		Entrypoint:      svc.Entrypoint,
		Env:             svc.Environment,
		Labels:          labels,
		Limits:          effectiveLimits(svc, in.Limits, in.Defaults),
		CgroupParent:    in.CgroupParent,
		User:            svc.User,
		WorkingDir:      svc.WorkingDir,
		Hostname:        svc.Hostname,
		Init:            true,
		ReadOnlyRootFS:  svc.ReadOnly,
		NoNewPrivileges: true,
		CapDrop:         []string{"ALL"},
		CapAdd:          unionCaps(svc.CapAdd),
		IDMap:           in.IDMap,
		RestartPolicy:   restartPolicy(svc.Restart),
		StopTimeoutSec:  stopTimeout(svc),
		StopSignal:      svc.StopSignal,
		Log: podman.LogConfig{
			Driver:       "json-file",
			MaxSizeBytes: int64(in.Log.MaxSize),
			MaxFiles:     in.Log.MaxFiles,
		},
		Health:       convertHealth(svc.Healthcheck),
		ShmSizeBytes: svc.ShmSize,
	}
	applyProfile(&spec, svc, in)
	// Networks: explicit, or the implicit default.
	if len(svc.Networks) == 0 {
		spec.Networks = []podman.NetAttach{{Name: networkName(dep, "default"), Aliases: []string{svc.Name}}}
	} else {
		for _, n := range sortedKeys(svc.Networks) {
			nc := svc.Networks[n]
			aliases := append([]string{}, nc.Aliases...)
			aliases = append(aliases, svc.Name)
			spec.Networks = append(spec.Networks, podman.NetAttach{Name: networkName(dep, n), Aliases: aliases})
		}
	}
	// Ports from the allocator.
	for _, p := range svc.Ports {
		hostPort, ok := in.Ports[PortKey{Service: svc.Name, Port: p.Target, Proto: p.Protocol}]
		if !ok {
			return nil, fmt.Errorf("translate: no port allocation for %s/%d/%s", svc.Name, p.Target, p.Protocol)
		}
		spec.Ports = append(spec.Ports, podman.PortPublish{
			HostIP:        in.HostIP,
			HostPort:      hostPort,
			ContainerPort: p.Target,
			Protocol:      p.Protocol,
		})
	}
	// Mounts.
	for _, v := range svc.Volumes {
		m, err := convertMount(in, svc.Name, v)
		if err != nil {
			return nil, err
		}
		spec.Mounts = append(spec.Mounts, m)
	}
	// Secrets: references only.
	for _, sec := range svc.Secrets {
		target := sec.Target
		if target == "" {
			target = "/run/secrets/" + sec.Source
		}
		spec.Secrets = append(spec.Secrets, podman.SecretMount{
			Name:   secretName(dep, sec.Source),
			Target: target,
			Mode:   sec.Mode,
		})
	}
	// WaitFor from depends_on.
	var waitFor []Dependency
	for _, d := range sortedKeys(svc.DependsOn) {
		waitFor = append(waitFor, Dependency{Service: d, Condition: string(svc.DependsOn[d])})
	}
	// Spec hash: computed without the revision/spec-hash labels, then
	// added so the reconciler can detect drift.
	spec.Labels[LabelSpecHash] = SpecHash(spec)
	return &ContainerPlan{Spec: spec, Service: svc.Name, WaitFor: waitFor}, nil
}

// BuilderCaps are the capabilities the builder profile adds: Buildah maps
// container root into its own user namespace (SETFCAP) and enters the image
// under construction (SYS_CHROOT, which also makes seccomp allow chroot).
var BuilderCaps = []string{"SETFCAP", "SYS_CHROOT"}

// applyProfile applies the CP-requested confinement profile of the
// service (guide §12.5). Everything else keeps the default hardening;
// the user namespace stays the main boundary in every profile.
func applyProfile(spec *podman.ContainerSpec, svc compose.Service, in Input) {
	prof := in.Profiles[svc.Name]
	if prof.AllowSetuid || prof.Nested {
		spec.NoNewPrivileges = false
	}
	if prof.Builder {
		// What Buildah needs with chroot isolation and the vfs driver, and
		// nothing else: no devices, no SYS_ADMIN, no-new-privileges stays.
		spec.CapAdd = unionCaps(append(append([]string{}, svc.CapAdd...), BuilderCaps...))
		if in.BuilderAppArmorProfile != "" {
			spec.Security = &podman.SecurityOpts{AppArmorProfile: in.BuilderAppArmorProfile}
		}
	}
	if !prof.Nested {
		return
	}
	spec.CapAdd = unionCaps(append(append([]string{}, svc.CapAdd...), "SYS_ADMIN"))
	spec.Devices = append([]string{}, NestedDevices...)
	spec.Security = &podman.SecurityOpts{
		LabelDisable:       true,
		SeccompProfilePath: in.Nested.SeccompProfile,
		AppArmorProfile:    in.Nested.AppArmorProfile,
		Unmask:             []string{"/proc/*"},
	}
	if svc.PidsLimit <= 0 && in.Nested.PidsLimit > 0 {
		spec.Limits.PidsLimit = in.Nested.PidsLimit
	}
	if in.IDMap.Size > UserNSBlock {
		env := make(map[string]string, len(spec.Env)+2)
		for k, v := range spec.Env {
			env[k] = v
		}
		env[EnvNestedSubIDStart] = strconv.Itoa(UserNSBlock)
		env[EnvNestedSubIDCount] = strconv.Itoa(in.IDMap.Size - UserNSBlock)
		spec.Env = env
	}
}

// effectiveLimits applies defaults -> compose -> CP overrides.
func effectiveLimits(svc compose.Service, ovr ResourceOverrides, def config.DefaultsConfig) podman.Limits {
	mem := int64(def.ServiceMemory)
	if svc.MemLimit > 0 {
		mem = svc.MemLimit
	}
	if ovr.MemoryBytes != nil {
		mem = *ovr.MemoryBytes
	}
	pids := int64(def.ServicePidsLimit)
	if svc.PidsLimit > 0 {
		pids = svc.PidsLimit
	}
	cpu := svc.CPUs
	if ovr.CPUMillicores != nil {
		cpu = float64(*ovr.CPUMillicores) / 1000
	}
	var quota int64
	if cpu > 0 {
		quota = int64(math.Round(cpu * cpuPeriodMicros))
		if quota < minCPUQuotaMicros {
			quota = minCPUQuotaMicros
		}
	}
	return podman.Limits{
		MemoryBytes:     mem,
		MemorySwapBytes: mem, // swap = memory: swap disabled
		CPUQuotaMicros:  quota,
		CPUPeriodMicros: cpuPeriodMicros,
		CPUShares:       svc.CPUShares,
		PidsLimit:       pids,
	}
}

// unionCaps returns the compose cap_add values (normalized, CAP_ prefix
// stripped) unioned with the default add-back set, sorted.
func unionCaps(caps []string) []string {
	set := map[string]bool{}
	for _, c := range DefaultCapAddBack {
		set[c] = true
	}
	for _, c := range caps {
		set[strings.ToUpper(strings.TrimPrefix(c, "CAP_"))] = true
	}
	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// restartPolicy maps a compose restart value onto podman's form.
func restartPolicy(restart string) string {
	switch {
	case restart == "" || restart == "no":
		return "no"
	case restart == "always":
		return "always"
	case restart == "unless-stopped":
		return "unless-stopped"
	case strings.HasPrefix(restart, "on-failure"):
		return "on-failure"
	}
	return "no"
}

// stopTimeout returns the stop timeout in seconds.
func stopTimeout(svc compose.Service) int {
	if svc.StopGracePeriod > 0 {
		return int(math.Round(svc.StopGracePeriod.Seconds()))
	}
	return defaultStopTimeoutSec
}

// convertHealth maps a compose healthcheck onto podman's form. compose-go
// already normalizes test to ["CMD",...]/["CMD-SHELL",...]/["NONE"].
func convertHealth(h *compose.Health) *podman.Health {
	if h == nil {
		return nil
	}
	return &podman.Health{
		Test:        h.Test,
		Interval:    h.Interval,
		Timeout:     h.Timeout,
		StartPeriod: h.StartPeriod,
		Retries:     h.Retries,
	}
}

// convertMount maps one compose volume onto a podman mount.
func convertMount(in Input, svc string, v compose.ServiceVolume) (podman.Mount, error) {
	switch v.Type {
	case "tmpfs":
		return podman.Mount{Type: "tmpfs", Target: v.Target, ReadOnly: v.ReadOnly}, nil
	case "volume":
		src := v.Source
		if src == "" {
			// Anonymous volume: generated, tracked, deleted with the
			// deployment.
			src = anonVolumeName(in.DeploymentID, svc, v.Target)
		} else {
			src = volumeName(in.DeploymentID, src)
		}
		return podman.Mount{Type: "volume", Source: src, Target: v.Target, ReadOnly: v.ReadOnly}, nil
	case "bind":
		return podman.Mount{}, fmt.Errorf("translate: bind mount %q is not allowed", v.Source)
	}
	return podman.Mount{}, fmt.Errorf("translate: unknown mount type %q", v.Type)
}

// quotaOptions builds the volume options from the disk override.
// quotaOptions returns the podman volume options for a deployment disk
// quota — none. The size is enforced by the XFS prjquota backend
// (internal/quota, ADR 0001) directly on the volume _data directory,
// never by podman: emitting {"size": N} here made podman 4.9 treat the
// volume as needing a mount (needsMount() only ignores UID/GID/SIZE/o,
// and "size" lowercase is not recognized), so it ran `mount  <_data>`
// with an empty device/type — exit 32 "wrong fs type" on every
// quota-deployment volume mount (task 47 diskquota e2e regression).
func quotaOptions(disk *int64) map[string]string {
	return nil
}

// SpecHash returns the first 16 hex chars of the sha256 of the
// canonical JSON of the spec, with the revision and spec-hash labels
// removed so updates are not mistaken for drift.
func SpecHash(s podman.ContainerSpec) string {
	labels := make(map[string]string, len(s.Labels))
	for k, v := range s.Labels {
		if k == LabelRevision || k == LabelSpecHash {
			continue
		}
		labels[k] = v
	}
	s.Labels = labels
	b, err := json.Marshal(s)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// baseLabels returns the managed/deployment/service/revision labels.
func baseLabels(dep, svc string, rev int) map[string]string {
	return map[string]string{
		LabelManaged:    "true",
		LabelDeployment: dep,
		LabelService:    svc,
		LabelRevision:   strconv.Itoa(rev),
	}
}

func containerName(dep, svc string) string { return "scagent-" + dep + "-" + svc + "-1" }
func networkName(dep, net string) string   { return "scagent-" + dep + "-" + net }
func volumeName(dep, vol string) string    { return "scagent-" + dep + "-" + vol }
func secretName(dep, name string) string   { return "scagent-" + dep + "-" + name }

// anonVolumeName derives a stable name for an anonymous volume from its
// target path.
func anonVolumeName(dep, svc, target string) string {
	sum := sha256.Sum256([]byte(target))
	return "scagent-" + dep + "-" + svc + "-anon-" + hex.EncodeToString(sum[:4])
}

// checkHealthyDeps rejects service_healthy dependencies whose target
// has no healthcheck (otherwise the engine would wait forever).
func checkHealthyDeps(p *compose.Project) error {
	for _, s := range p.Services {
		for dep, cond := range s.DependsOn {
			if cond != compose.ConditionHealthy {
				continue
			}
			target := serviceByName(p, dep)
			if target.Healthcheck == nil {
				return apierr.NewCode(apierr.InvalidCompose,
					fmt.Sprintf("service %q depends on %q with service_healthy but %q has no healthcheck", s.Name, dep, dep))
			}
		}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func serviceByName(p *compose.Project, name string) compose.Service {
	for _, s := range p.Services {
		if s.Name == name {
			return s
		}
	}
	return compose.Service{}
}
