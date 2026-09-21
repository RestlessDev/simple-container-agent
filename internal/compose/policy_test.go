// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"encoding/json"
	"errors"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/config"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// testPolicy is the default policy used by the rule tests.
func testPolicy() config.Policy {
	return config.Default().Policy()
}

func rulesOf(vs []Violation) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = v.Rule
	}
	return out
}

func TestPolicy_RulesReject(t *testing.T) {
	tests := []struct {
		name     string
		yamlFile string
		project  func() *Project // overrides yamlFile when set
		want     []string
		pol      config.Policy
	}{
		{"privileged", "privileged.yaml", nil, []string{apitypes.RulePrivileged}, testPolicy()},
		{"host_network", "host_network.yaml", nil, []string{apitypes.RuleHostNetwork}, testPolicy()},
		{"host_pid_ipc", "host_pid_ipc.yaml", nil, []string{apitypes.RuleHostPidIpc}, testPolicy()},
		{"bind_mount", "bind_mount.yaml", nil, []string{apitypes.RuleBindMount}, testPolicy()},
		{"docker_socket", "docker_socket.yaml", nil, []string{apitypes.RuleDockerSocket}, testPolicy()},
		{"devices", "devices.yaml", nil, []string{apitypes.RuleDevices}, testPolicy()},
		{"cap_add", "cap_add.yaml", nil, []string{apitypes.RuleCapAdd}, testPolicy()},
		{"security_opt", "security_opt.yaml", nil, []string{apitypes.RuleSecurityOpt}, testPolicy()},
		{"sysctls", "sysctls.yaml", nil, []string{apitypes.RuleSysctls}, testPolicy()},
		{"build", "build.yaml", nil, []string{apitypes.RuleBuild}, testPolicy()},
		{"extends_include_env_file", "extends_include_env_file.yaml", nil, []string{apitypes.RuleExtendsIncludeEnvFile}, testPolicy()},
		// compose-go rejects a service with neither image nor build, so
		// the project is constructed directly.
		{"image_required", "image_required.yaml", func() *Project {
			return &Project{Name: "pol", Services: []Service{{Name: "web", Command: []string{"serve"}}}}
		}, []string{apitypes.RuleImageRequired}, testPolicy()},
		{"image_ref_invalid", "image_ref_invalid.yaml", nil, []string{apitypes.RuleImageRefInvalid}, testPolicy()},
		{"registry_not_allowed", "registry_not_allowed.yaml", nil, []string{apitypes.RuleRegistryNotAllowed}, func() config.Policy {
			p := testPolicy()
			p.AllowedRegistries = []string{"docker.io"}
			return p
		}()},
		{"port_reserved", "port_reserved.yaml", nil, []string{apitypes.RulePortReserved}, testPolicy()},
		{"port_privileged", "port_privileged.yaml", nil, []string{apitypes.RulePortPrivileged}, testPolicy()},
		{"ports_limit", "ports_limit.yaml", nil, []string{apitypes.RulePortsLimit}, func() config.Policy {
			p := testPolicy()
			p.MaxPortsPerService = 2
			return p
		}()},
		{"services_limit", "services_limit.yaml", nil, []string{apitypes.RuleServicesLimit}, func() config.Policy {
			p := testPolicy()
			p.MaxServices = 2
			return p
		}()},
		{"network_external", "network_external.yaml", nil, []string{apitypes.RuleNetworkExternal}, testPolicy()},
		{"volume_driver", "volume_driver.yaml", nil, []string{apitypes.RuleVolumeDriver}, testPolicy()},
		{"name_invalid", "name_invalid.yaml", nil, []string{apitypes.RuleNameInvalid}, testPolicy()},
		{"env_too_large", "env_too_large.yaml", nil, []string{apitypes.RuleEnvTooLarge}, func() config.Policy {
			p := testPolicy()
			p.MaxEnvBytes = 64
			return p
		}()},
		{"unsupported_key", "unsupported_key.yaml", nil, []string{apitypes.RuleUnsupportedKey}, testPolicy()},
		{"restart_invalid", "restart_invalid.yaml", nil, []string{apitypes.RuleRestartInvalid}, testPolicy()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var p *Project
			if tc.project != nil {
				p = tc.project()
			} else {
				p = mustParse(t, fixture(t, "policy/"+tc.yamlFile), nil, "pol")
			}
			vs := Check(p, tc.pol)
			if got := rulesOf(vs); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Check: got rules %v, want %v (violations: %+v)", got, tc.want, vs)
			}
		})
	}
}

func TestPolicy_AcceptsSafeVariants(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		pol  config.Policy
	}{
		{"privileged", "services:\n  web:\n    image: nginx\n    privileged: false\n", testPolicy()},
		{"host_network", "services:\n  web:\n    image: nginx\n    network_mode: bridge\n", testPolicy()},
		{"host_pid_ipc", "services:\n  web:\n    image: nginx\n", testPolicy()},
		{"bind_mount", "volumes:\n  data: {}\nservices:\n  web:\n    image: nginx\n    volumes:\n      - data:/x\n", testPolicy()},
		{"docker_socket", "services:\n  web:\n    image: nginx\n", testPolicy()},
		{"devices", "services:\n  web:\n    image: nginx\n", testPolicy()},
		{"cap_add", "services:\n  web:\n    image: nginx\n    cap_add:\n      - NET_BIND_SERVICE\n      - cap_chown\n", testPolicy()},
		{"security_opt", "services:\n  web:\n    image: nginx\n    security_opt:\n      - no-new-privileges\n", testPolicy()},
		{"sysctls", "services:\n  web:\n    image: nginx\n    sysctls:\n      net.ipv4.ip_unprivileged_port_start: 1024\n", testPolicy()},
		{"build", "services:\n  web:\n    image: nginx\n", testPolicy()},
		{"extends_include_env_file", "services:\n  web:\n    image: nginx\n", testPolicy()},
		{"image_required", "services:\n  web:\n    image: nginx\n", testPolicy()},
		{"image_ref_invalid", "services:\n  web:\n    image: docker.io/library/nginx:1.27\n", testPolicy()},
		{"registry_not_allowed", "services:\n  web:\n    image: docker.io/library/nginx\n", func() config.Policy {
			p := testPolicy()
			p.AllowedRegistries = []string{"docker.io"}
			return p
		}()},
		{"port_reserved", "services:\n  web:\n    image: nginx\n    ports:\n      - \"8080:80\"\n", testPolicy()},
		{"port_privileged", "services:\n  web:\n    image: nginx\n    ports:\n      - \"8080:80\"\n", testPolicy()},
		{"ports_limit", "services:\n  web:\n    image: nginx\n    ports:\n      - \"8080:80\"\n", func() config.Policy {
			p := testPolicy()
			p.MaxPortsPerService = 2
			return p
		}()},
		{"services_limit", "services:\n  web:\n    image: nginx\n", func() config.Policy {
			p := testPolicy()
			p.MaxServices = 2
			return p
		}()},
		{"network_external", "networks:\n  int:\n    internal: true\nservices:\n  web:\n    image: nginx\n    networks: [int]\n", testPolicy()},
		{"volume_driver", "volumes:\n  data:\n    driver: local\nservices:\n  web:\n    image: nginx\n    volumes:\n      - data:/x\n", testPolicy()},
		{"name_invalid", "services:\n  web:\n    image: nginx\n", testPolicy()},
		{"env_too_large", "services:\n  web:\n    image: nginx\n    environment:\n      A: small\n", func() config.Policy {
			p := testPolicy()
			p.MaxEnvBytes = 64
			return p
		}()},
		{"unsupported_key", "services:\n  web:\n    image: nginx\n", testPolicy()},
		{"restart_invalid", "services:\n  web:\n    image: nginx\n    restart: on-failure:3\n", testPolicy()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := mustParse(t, []byte(tc.yaml), nil, "pol")
			if vs := Check(p, tc.pol); len(vs) != 0 {
				t.Fatalf("Check: got %d violations %+v, want none", len(vs), vs)
			}
		})
	}
}

// TestPolicy_UserRootNS_Accepted documents that user: "0" is allowed:
// root inside the container maps to an unprivileged host range (A1).
func TestPolicy_UserRootNS_Accepted(t *testing.T) {
	p := mustParse(t, []byte("services:\n  web:\n    image: nginx\n    user: \"0\"\n"), nil, "pol")
	if vs := Check(p, testPolicy()); len(vs) != 0 {
		t.Fatalf("Check: got %d violations %+v, want none", len(vs), vs)
	}
}

func TestPolicy_ReportsAllViolationsAtOnce(t *testing.T) {
	yaml := []byte(`
services:
  web:
    image: nginx
    privileged: true
    network_mode: host
    pid: host
    cap_add: [SYS_ADMIN]
    security_opt: [seccomp=unconfined]
`)
	p := mustParse(t, yaml, nil, "pol")
	vs := Check(p, testPolicy())
	if len(vs) != 5 {
		t.Fatalf("Check: got %d violations %+v, want 5", len(vs), vs)
	}
	want := []string{
		apitypes.RuleCapAdd, apitypes.RuleHostNetwork, apitypes.RuleHostPidIpc,
		apitypes.RulePrivileged, apitypes.RuleSecurityOpt,
	}
	if got := rulesOf(vs); !reflect.DeepEqual(got, want) {
		t.Fatalf("rules: got %v, want %v", got, want)
	}
}

func TestPolicy_OrderIsStable(t *testing.T) {
	yaml := []byte(`
services:
  zed:
    image: nginx
    privileged: true
    cap_add: [SYS_ADMIN]
  alpha:
    image: nginx
    privileged: true
`)
	p := mustParse(t, yaml, nil, "pol")
	var first []Violation
	for i := 0; i < 20; i++ {
		vs := Check(p, testPolicy())
		if i == 0 {
			first = vs
			continue
		}
		if !reflect.DeepEqual(first, vs) {
			t.Fatalf("run %d differs from run 0", i)
		}
	}
	// Sorted by (Service, Rule, Path): alpha before zed; within zed,
	// cap_add before privileged.
	if first[0].Service != "alpha" || first[1].Service != "zed" {
		t.Fatalf("service order: got %s, %s", first[0].Service, first[1].Service)
	}
	if first[1].Rule != apitypes.RuleCapAdd || first[2].Rule != apitypes.RulePrivileged {
		t.Fatalf("rule order within zed: got %s, %s", first[1].Rule, first[2].Rule)
	}
}

func TestPolicy_MinimalComposePasses(t *testing.T) {
	p := mustParse(t, fixture(t, "minimal.yaml"), nil, "minimal")
	if vs := Check(p, testPolicy()); len(vs) != 0 {
		t.Fatalf("Check: got %d violations %+v, want none", len(vs), vs)
	}
}

func TestPolicy_ToAPIErrorShape(t *testing.T) {
	p := mustParse(t, fixture(t, "policy/privileged.yaml"), nil, "pol")
	vs := Check(p, testPolicy())
	err := ToAPIError(vs)
	var ae *apierr.Error
	if !errors.As(err, &ae) {
		t.Fatalf("ToAPIError: got %v, want *apierr.Error", err)
	}
	if ae.Code != apierr.PolicyViolation {
		t.Fatalf("code: got %q, want %q", ae.Code, apierr.PolicyViolation)
	}
	if status, ok := apierr.StatusOf(ae.Code); !ok || status != 422 {
		t.Fatalf("status: got %d, want 422", status)
	}
	got, err := json.MarshalIndent(ae, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	testutil.Golden(t, "policy_violation", got)
}

// TestPolicy_PropertyNoPanic feeds random projects to Check; it must
// never panic and must always return sorted violations.
func TestPolicy_PropertyNoPanic(t *testing.T) {
	// #nosec G404 -- deterministic test data, not security.
	rng := rand.New(rand.NewSource(42))
	pol := testPolicy()
	for i := 0; i < 500; i++ {
		p := randomProject(rng)
		vs := Check(p, pol)
		for j := 1; j < len(vs); j++ {
			a, b := vs[j-1], vs[j]
			if a.Service > b.Service || (a.Service == b.Service && a.Rule > b.Rule) ||
				(a.Service == b.Service && a.Rule == b.Rule && a.Path > b.Path) {
				t.Fatalf("violations not sorted at %d: %+v before %+v", j, a, b)
			}
		}
	}
}

// randomProject builds a random Project with values drawn from both
// safe and unsafe domains.
func randomProject(rng *rand.Rand) *Project {
	names := []string{"web", "db", "Bad_Name", "a-b.c", "x y"}
	images := []string{"nginx", "ghcr.io/acme/web:1.0", "UPPER/name", "", "docker.io/library/nginx@sha256:" + strings.Repeat("a", 64)}
	restarts := []string{"", "always", "on-failure:2", "always-once"}
	p := &Project{Name: "p"}
	n := rng.Intn(4)
	for i := 0; i < n; i++ {
		s := Service{
			Name:        names[rng.Intn(len(names))],
			Image:       images[rng.Intn(len(images))],
			Privileged:  rng.Intn(2) == 0,
			NetworkMode: []string{"", "bridge", "host"}[rng.Intn(3)],
			Pid:         []string{"", "host"}[rng.Intn(2)],
			Restart:     restarts[rng.Intn(len(restarts))],
			CapAdd:      []string{"NET_ADMIN", "SYS_ADMIN", "ALL"}[rng.Intn(3):3],
			SecurityOpt: []string{"no-new-privileges", "seccomp=unconfined"}[rng.Intn(2):2],
			Sysctls:     map[string]string{"kernel.hostname": "x"},
			Build:       rng.Intn(2) == 0,
			Unsupported: []string{"services." + names[0] + ".dns"},
		}
		if rng.Intn(2) == 0 {
			s.Ports = []Port{{Target: 80, Published: 8080}, {Target: 80, Published: 80}}
		}
		if rng.Intn(2) == 0 {
			s.Volumes = []ServiceVolume{{Type: "volume", Source: "data", Target: "/x"}, {Type: "bind", Source: "/host", Target: "/y"}}
		}
		p.Services = append(p.Services, s)
	}
	if rng.Intn(2) == 0 {
		p.Networks = []Network{{Name: "ext", External: true}, {Name: "int"}}
	}
	if rng.Intn(2) == 0 {
		p.Volumes = []Volume{{Name: "data", Driver: "nfs"}, {Name: "local"}}
	}
	if rng.Intn(2) == 0 {
		p.Unsupported = []string{"include"}
	}
	return p
}
