// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/RestlessDev/simple-container-agent/internal/config"
	"github.com/RestlessDev/simple-container-agent/internal/engine"
)

// localFeatures are the gated features the operator allows in
// /etc/scagent/config.yaml: the ceiling for the fleet's feature_flags.
func localFeatures(cfg config.Config) map[string]bool {
	return map[string]bool{
		"exec":                         cfg.Features.Exec,
		engine.FeatureAllowSetuid:      cfg.Features.AllowSetuid,
		engine.FeatureNestedContainers: cfg.Features.NestedContainers,
		engine.FeatureImageBuilds:      cfg.Features.ImageBuilds,
	}
}

// fleetFlags reads the applied fleet config's feature_flags.
type fleetFlags interface {
	FeatureFlags(ctx context.Context) map[string]bool
}

// featureGate implements engine.FeatureGate: a feature is usable only
// when the local config allows it, the fleet config enables it, and
// (for the nested and builder profiles) the host preflight passes.
type featureGate struct {
	cfg       config.Config
	fleet     fleetFlags
	preflight func() (bool, string) // nested-containers host checks
	builder   func() (bool, string) // image-builds host checks
}

func (g featureGate) Feature(ctx context.Context, name string) (bool, string) {
	if !localFeatures(g.cfg)[name] {
		return false, "disabled in local config (features." + name + ")"
	}
	var flags map[string]bool
	if g.fleet != nil {
		flags = g.fleet.FeatureFlags(ctx)
	}
	if !flags[name] {
		return false, "not enabled in fleet config (feature_flags." + name + ")"
	}
	if name == engine.FeatureNestedContainers && g.preflight != nil {
		if ok, why := g.preflight(); !ok {
			return false, "host preflight failed: " + why
		}
	}
	if name == engine.FeatureImageBuilds && g.builder != nil {
		if ok, why := g.builder(); !ok {
			return false, "host preflight failed: " + why
		}
	}
	return true, ""
}

// builderAppArmor is the AppArmor profile of builder services, installed
// by the installer (install/etc/apparmor-builder).
const builderAppArmor = "scagent-builder"

// builderAppArmorProfile returns the profile builder services must use:
// none on a host without AppArmor, where naming one makes Podman fail.
func builderAppArmorProfile(root string) string {
	b, err := os.ReadFile(filepath.Join(root, "/sys/module/apparmor/parameters/enabled"))
	if err != nil || strings.TrimSpace(string(b)) != "Y" {
		return ""
	}
	return builderAppArmor
}

// builderPreflight checks that the builder AppArmor profile is loaded
// where one is needed.
func builderPreflight(root string) (bool, string) {
	name := builderAppArmorProfile(root)
	if name == "" {
		return true, ""
	}
	b, err := os.ReadFile(filepath.Join(root, "/sys/kernel/security/apparmor/profiles"))
	if err != nil {
		return false, "cannot list the loaded AppArmor profiles: " + err.Error()
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, name+" (") {
			return true, ""
		}
	}
	return false, "AppArmor profile " + name + " is not loaded (run the installer again)"
}

// nestedPreflight checks what the nested profile needs from the host:
// the FUSE and TUN devices, user namespaces, and the configured seccomp
// profile. root prefixes every path (tests); "" is the real root.
func nestedPreflight(cfg config.Config, root string) (bool, string) {
	for _, dev := range []string{"/dev/fuse", "/dev/net/tun"} {
		if _, err := os.Stat(filepath.Join(root, dev)); err != nil {
			return false, dev + " is missing (load the fuse/tun modules)"
		}
	}
	if b, err := os.ReadFile(filepath.Join(root, "/proc/sys/user/max_user_namespaces")); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n == 0 {
			return false, "user namespaces are disabled (user.max_user_namespaces = 0)"
		}
	}
	if p := cfg.Nested.SeccompProfile; p != "" {
		if _, err := os.Stat(filepath.Join(root, p)); err != nil {
			return false, "seccomp profile " + p + " is missing"
		}
	}
	return true, ""
}

// nestedAppArmorNote explains a likely failure on hosts that restrict
// unprivileged user namespaces through AppArmor (Ubuntu 23.10+), when
// no AppArmor profile override is configured; "" when not applicable.
func nestedAppArmorNote(cfg config.Config, root string) string {
	b, err := os.ReadFile(filepath.Join(root, "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"))
	if err != nil || strings.TrimSpace(string(b)) != "1" || cfg.Nested.AppArmorProfile != "" {
		return ""
	}
	return "kernel.apparmor_restrict_unprivileged_userns=1: if nested podman fails with " +
		"\"permission denied\" on user namespaces, set nested.apparmor_profile"
}

// capabilities is the capability map of /agent/info and registration
// facts (guide §10.1).
func capabilities(cfg config.Config, quotaOK, nestedOK, builderOK bool) map[string]bool {
	return map[string]bool{
		"compose": true, "wireguard": !cfg.Wireguard.AllowDirect,
		"host_restarts": cfg.Features.HostRestarts,
		"disk_quota":    quotaOK, "backup": true, "cgroup_v2": true, "exec": cfg.Features.Exec,
		engine.FeatureAllowSetuid:      cfg.Features.AllowSetuid,
		engine.FeatureNestedContainers: cfg.Features.NestedContainers && nestedOK,
		engine.FeatureImageBuilds:      cfg.Features.ImageBuilds && builderOK,
	}
}
