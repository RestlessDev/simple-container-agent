// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/config"
	"github.com/RestlessDev/simple-container-agent/internal/engine"
)

type staticFlags map[string]bool

func (s staticFlags) FeatureFlags(context.Context) map[string]bool { return s }

// All eight combinations of the three gates (local, fleet, request) of
// the nested profile: only local+fleet admits a request; without a
// request nothing is asked. allow_setuid follows the same rule.
func TestFeatureGate_LocalAndFleetRequired(t *testing.T) {
	for _, name := range []string{engine.FeatureNestedContainers, engine.FeatureAllowSetuid, engine.FeatureImageBuilds} {
		for _, local := range []bool{false, true} {
			for _, fleetOn := range []bool{false, true} {
				cfg := config.Default()
				cfg.Features.NestedContainers = local
				cfg.Features.AllowSetuid = local
				cfg.Features.ImageBuilds = local
				g := featureGate{cfg: cfg, fleet: staticFlags{name: fleetOn}, preflight: func() (bool, string) { return true, "" }}
				ok, why := g.Feature(context.Background(), name)
				if ok != (local && fleetOn) {
					t.Fatalf("%s local=%v fleet=%v: ok=%v (%s)", name, local, fleetOn, ok, why)
				}
				switch {
				case !local && !strings.Contains(why, "local config"):
					t.Fatalf("%s: reason %q should name the local config", name, why)
				case local && !fleetOn && !strings.Contains(why, "fleet config"):
					t.Fatalf("%s: reason %q should name the fleet config", name, why)
				}
			}
		}
	}
	// The preflight is the last gate of the nested profile.
	cfg := config.Default()
	cfg.Features.NestedContainers = true
	g := featureGate{cfg: cfg, fleet: staticFlags{engine.FeatureNestedContainers: true},
		preflight: func() (bool, string) { return false, "/dev/fuse is missing" }}
	if ok, why := g.Feature(context.Background(), engine.FeatureNestedContainers); ok || !strings.Contains(why, "/dev/fuse") {
		t.Fatalf("preflight: ok=%v why=%q", ok, why)
	}
}

// A host with AppArmor needs the builder profile loaded; one without must
// not name a profile at all.
func TestBuilderPreflight(t *testing.T) {
	root := t.TempDir()
	if ok, why := builderPreflight(root); !ok || builderAppArmorProfile(root) != "" {
		t.Fatalf("no AppArmor: ok=%v why=%q", ok, why)
	}
	put := func(p, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, p), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("sys/module/apparmor/parameters/enabled", "Y\n")
	put("sys/kernel/security/apparmor/profiles", "crun (unconfined)\nscagent-builder-old (enforce)\n")
	if ok, why := builderPreflight(root); ok || !strings.Contains(why, "not loaded") {
		t.Fatalf("profile missing: ok=%v why=%q", ok, why)
	}
	put("sys/kernel/security/apparmor/profiles", "crun (unconfined)\nscagent-builder (complain)\n")
	if ok, why := builderPreflight(root); !ok || builderAppArmorProfile(root) != "scagent-builder" {
		t.Fatalf("profile loaded: ok=%v why=%q", ok, why)
	}
	cfg := config.Default()
	g := featureGate{cfg: cfg, fleet: staticFlags{engine.FeatureImageBuilds: true}, builder: func() (bool, string) { return false, "not loaded" }}
	g.cfg.Features.ImageBuilds = true
	if ok, why := g.Feature(context.Background(), engine.FeatureImageBuilds); ok || !strings.Contains(why, "not loaded") {
		t.Fatalf("gate ignores the preflight: ok=%v why=%q", ok, why)
	}
}

func TestNestedPreflight(t *testing.T) {
	root := t.TempDir()
	cfg := config.Default()
	if ok, why := nestedPreflight(cfg, root); ok || !strings.Contains(why, "/dev/fuse") {
		t.Fatalf("no devices: ok=%v why=%q", ok, why)
	}
	for _, p := range []string{"dev/fuse", "dev/net/tun", "proc/sys/user/max_user_namespaces"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(root, "dev/fuse"), nil, 0o600)
	_ = os.WriteFile(filepath.Join(root, "dev/net/tun"), nil, 0o600)
	_ = os.WriteFile(filepath.Join(root, "proc/sys/user/max_user_namespaces"), []byte("0\n"), 0o600)
	if ok, why := nestedPreflight(cfg, root); ok || !strings.Contains(why, "max_user_namespaces") {
		t.Fatalf("userns off: ok=%v why=%q", ok, why)
	}
	_ = os.WriteFile(filepath.Join(root, "proc/sys/user/max_user_namespaces"), []byte("63000\n"), 0o600)
	if ok, why := nestedPreflight(cfg, root); !ok {
		t.Fatalf("all present: %s", why)
	}
	cfg.Nested.SeccompProfile = "/etc/scagent/seccomp-nested.json"
	if ok, _ := nestedPreflight(cfg, root); ok {
		t.Fatal("a configured but missing seccomp profile must fail")
	}
	cfg.Features.NestedContainers = true
	if c := checkNested(cfg, root); c.OK {
		t.Fatalf("doctor = %+v", c)
	}
}

func TestFeatureSource_ExecFleetCanTurnOff(t *testing.T) {
	cfg := config.Default()
	cfg.Features.Exec = true
	if !(featureSource{cfg: cfg, fleet: staticFlags{}}).Exec() {
		t.Fatal("exec allowed locally and not mentioned by the fleet stays on")
	}
	if (featureSource{cfg: cfg, fleet: staticFlags{"exec": false}}).Exec() {
		t.Fatal("feature_flags.exec: false turns exec off")
	}
	caps := featureSource{cfg: cfg, quotaOK: func() bool { return false }, nested: func() (bool, string) { return true, "" }}.Capabilities()
	if caps["disk_quota"] || caps[engine.FeatureNestedContainers] {
		t.Fatalf("caps = %v (no quota; nested off locally)", caps)
	}
}
