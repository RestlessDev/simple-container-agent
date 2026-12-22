// SPDX-License-Identifier: Apache-2.0

package translate

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/compose"
	"github.com/RestlessDev/simple-container-agent/internal/config"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	// #nosec G304 -- path is built from the fixed testdata dir and name.
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

func parseFixture(t *testing.T, name string) *compose.Project {
	t.Helper()
	p, err := compose.Parse(t.Context(), fixture(t, name), nil, "dep1")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return p
}

func testInput(p *compose.Project) Input {
	cfg := config.Default()
	images := map[string]string{}
	for _, s := range p.Services {
		images[s.Name] = "docker.io/library/" + s.Name + "@sha256:" + strings.Repeat("ab", 32)
	}
	return Input{
		DeploymentID:   "dep1",
		Revision:       3,
		Project:        p,
		IDMap:          podman.IDMap{HostBase: 1000000, Size: 65536},
		Ports:          map[PortKey]int{},
		HostIP:         "10.0.0.1",
		ResolvedImages: images,
		CgroupParent:   "scagent.slice",
		Defaults:       cfg.Defaults,
		Log:            cfg.Logs,
	}
}

func TestTranslate_Minimal(t *testing.T) {
	p := parseFixture(t, "minimal.yaml")
	in := testInput(p)
	plan, err := Translate(in)
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	got, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	testutil.Golden(t, "minimal", got)
}

func TestTranslate_WebAndDB(t *testing.T) {
	p := parseFixture(t, "web_and_db.yaml")
	in := testInput(p)
	in.Ports[PortKey{Service: "web", Port: 80, Proto: "tcp"}] = 38080
	plan, err := Translate(in)
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	got, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	testutil.Golden(t, "web_and_db", got)
}

func TestTranslate_UDPAndTCPPorts(t *testing.T) {
	p := parseFixture(t, "udp_tcp.yaml")
	in := testInput(p)
	in.Ports[PortKey{Service: "game", Port: 8080, Proto: "tcp"}] = 38080
	in.Ports[PortKey{Service: "game", Port: 8081, Proto: "udp"}] = 38081
	plan, err := Translate(in)
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	got, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	testutil.Golden(t, "udp_tcp", got)
}

func TestTranslate_Secrets(t *testing.T) {
	p := parseFixture(t, "secrets.yaml")
	in := testInput(p)
	plan, err := Translate(in)
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	got, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	testutil.Golden(t, "secrets", got)
}

func TestTranslate_LabelsOnEveryResource(t *testing.T) {
	p := parseFixture(t, "web_and_db.yaml")
	in := testInput(p)
	in.Ports[PortKey{Service: "web", Port: 80, Proto: "tcp"}] = 38080
	plan, err := Translate(in)
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	for _, n := range plan.Networks {
		checkLabels(t, n.Labels, "dep1", "")
	}
	for _, v := range plan.Volumes {
		checkLabels(t, v.Labels, "dep1", "")
	}
	for _, c := range plan.Containers {
		checkLabels(t, c.Spec.Labels, "dep1", c.Service)
		if c.Spec.Labels[LabelSpecHash] == "" {
			t.Fatalf("container %s missing spec-hash label", c.Service)
		}
	}
}

func checkLabels(t *testing.T, labels map[string]string, dep, svc string) {
	t.Helper()
	if labels[LabelManaged] != "true" {
		t.Fatalf("labels %v: managed != true", labels)
	}
	if labels[LabelDeployment] != dep {
		t.Fatalf("labels %v: deployment != %s", labels, dep)
	}
	if labels[LabelService] != svc {
		t.Fatalf("labels %v: service != %s", labels, svc)
	}
	if labels[LabelRevision] != "3" {
		t.Fatalf("labels %v: revision != 3", labels)
	}
}

func TestTranslate_HardeningDefaults(t *testing.T) {
	p := parseFixture(t, "minimal.yaml")
	in := testInput(p)
	plan, err := Translate(in)
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	spec := plan.Containers[0].Spec
	if !spec.NoNewPrivileges {
		t.Fatalf("NoNewPrivileges: got false, want true")
	}
	if len(spec.CapDrop) != 1 || spec.CapDrop[0] != "ALL" {
		t.Fatalf("CapDrop: got %v, want [ALL]", spec.CapDrop)
	}
	if !spec.Init {
		t.Fatalf("Init: got false, want true")
	}
	if spec.Limits.PidsLimit != int64(in.Defaults.ServicePidsLimit) {
		t.Fatalf("PidsLimit: got %d, want %d", spec.Limits.PidsLimit, in.Defaults.ServicePidsLimit)
	}
	if spec.IDMap != in.IDMap {
		t.Fatalf("IDMap: got %+v, want %+v", spec.IDMap, in.IDMap)
	}
	if spec.Log.Driver != "json-file" || spec.Log.MaxSizeBytes != int64(in.Log.MaxSize) || spec.Log.MaxFiles != in.Log.MaxFiles {
		t.Fatalf("Log: got %+v", spec.Log)
	}
	if spec.StopTimeoutSec != 10 {
		t.Fatalf("StopTimeoutSec: got %d, want 10", spec.StopTimeoutSec)
	}
	if spec.CgroupParent != "scagent.slice" {
		t.Fatalf("CgroupParent: got %q", spec.CgroupParent)
	}
	if spec.Limits.MemoryBytes != int64(in.Defaults.ServiceMemory) {
		t.Fatalf("MemoryBytes: got %d, want %d", spec.Limits.MemoryBytes, in.Defaults.ServiceMemory)
	}
	if spec.Limits.MemorySwapBytes != spec.Limits.MemoryBytes {
		t.Fatalf("MemorySwapBytes: got %d, want %d (swap disabled)", spec.Limits.MemorySwapBytes, spec.Limits.MemoryBytes)
	}
}

func TestTranslate_DefaultNetworkPerDeployment(t *testing.T) {
	p := parseFixture(t, "minimal.yaml")
	in := testInput(p)
	plan, err := Translate(in)
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	if len(plan.Networks) != 1 || plan.Networks[0].Name != "scagent-dep1-default" {
		t.Fatalf("Networks: got %+v, want scagent-dep1-default", plan.Networks)
	}
	spec := plan.Containers[0].Spec
	if len(spec.Networks) != 1 || spec.Networks[0].Name != "scagent-dep1-default" {
		t.Fatalf("Networks: got %+v", spec.Networks)
	}
}

func TestTranslate_ServiceAliasesIncludeServiceName(t *testing.T) {
	p := parseFixture(t, "web_and_db.yaml")
	in := testInput(p)
	in.Ports[PortKey{Service: "web", Port: 80, Proto: "tcp"}] = 38080
	plan, err := Translate(in)
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	var web podman.ContainerSpec
	for _, c := range plan.Containers {
		if c.Service == "web" {
			web = c.Spec
		}
	}
	found := false
	for _, n := range web.Networks {
		if n.Name == "scagent-dep1-frontend" {
			found = true
			if !containsStr(n.Aliases, "web") || !containsStr(n.Aliases, "www") {
				t.Fatalf("frontend aliases: got %v, want web and www", n.Aliases)
			}
		}
	}
	if !found {
		t.Fatalf("web not attached to frontend: %+v", web.Networks)
	}
}

func TestTranslate_InternalNetworks(t *testing.T) {
	p := parseFixture(t, "web_and_db.yaml")
	in := testInput(p)
	in.Ports[PortKey{Service: "web", Port: 80, Proto: "tcp"}] = 38080
	plan, err := Translate(in)
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	for _, n := range plan.Networks {
		if n.Name == "scagent-dep1-backend" && !n.Internal {
			t.Fatalf("backend network not internal: %+v", n)
		}
		if n.Name == "scagent-dep1-frontend" && n.Internal {
			t.Fatalf("frontend network internal: %+v", n)
		}
	}
}

func TestTranslate_PortsUseAllocatedHostPorts(t *testing.T) {
	p := parseFixture(t, "udp_tcp.yaml")
	in := testInput(p)
	in.Ports[PortKey{Service: "game", Port: 8080, Proto: "tcp"}] = 38080
	in.Ports[PortKey{Service: "game", Port: 8081, Proto: "udp"}] = 38081
	plan, err := Translate(in)
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	spec := plan.Containers[0].Spec
	if len(spec.Ports) != 2 {
		t.Fatalf("Ports: got %+v", spec.Ports)
	}
	if spec.Ports[0].HostPort != 38080 || spec.Ports[0].ContainerPort != 8080 || spec.Ports[0].Protocol != "tcp" {
		t.Fatalf("Ports[0]: got %+v", spec.Ports[0])
	}
	if spec.Ports[1].HostPort != 38081 || spec.Ports[1].Protocol != "udp" {
		t.Fatalf("Ports[1]: got %+v", spec.Ports[1])
	}
}

func TestTranslate_MissingAllocationIsError(t *testing.T) {
	p := parseFixture(t, "udp_tcp.yaml")
	in := testInput(p)
	// No port allocations at all.
	_, err := Translate(in)
	if err == nil || !strings.Contains(err.Error(), "no port allocation") {
		t.Fatalf("Translate: got %v, want missing allocation error", err)
	}
}

func TestTranslate_PortHostIPIsTunnelIP(t *testing.T) {
	p := parseFixture(t, "udp_tcp.yaml")
	in := testInput(p)
	in.Ports[PortKey{Service: "game", Port: 8080, Proto: "tcp"}] = 38080
	in.Ports[PortKey{Service: "game", Port: 8081, Proto: "udp"}] = 38081
	plan, err := Translate(in)
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	for _, p := range plan.Containers[0].Spec.Ports {
		if p.HostIP != "10.0.0.1" {
			t.Fatalf("HostIP: got %q, want 10.0.0.1", p.HostIP)
		}
	}
}

func TestTranslate_LimitsOverridePrecedence(t *testing.T) {
	p := parseFixture(t, "minimal.yaml")
	in := testInput(p)
	// compose sets nothing; CP override wins over default.
	mem := int64(256 << 20)
	cpu := int64(500)
	in.Limits = ResourceOverrides{MemoryBytes: &mem, CPUMillicores: &cpu}
	plan, err := Translate(in)
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	spec := plan.Containers[0].Spec
	if spec.Limits.MemoryBytes != mem {
		t.Fatalf("MemoryBytes: got %d, want %d", spec.Limits.MemoryBytes, mem)
	}
	if spec.Limits.CPUQuotaMicros != 50000 {
		t.Fatalf("CPUQuotaMicros: got %d, want 50000", spec.Limits.CPUQuotaMicros)
	}
}

func TestTranslate_MemoryAndCPUConversion(t *testing.T) {
	yaml := []byte(`
services:
  web:
    image: nginx
    mem_limit: 512m
    cpus: 1.5
`)
	p, err := compose.Parse(t.Context(), yaml, nil, "dep1")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	in := testInput(p)
	plan, err := Translate(in)
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	spec := plan.Containers[0].Spec
	if spec.Limits.MemoryBytes != 512*1024*1024 {
		t.Fatalf("MemoryBytes: got %d, want %d", spec.Limits.MemoryBytes, 512*1024*1024)
	}
	if spec.Limits.CPUQuotaMicros != 150000 || spec.Limits.CPUPeriodMicros != 100000 {
		t.Fatalf("CPU: got quota=%d period=%d, want 150000/100000", spec.Limits.CPUQuotaMicros, spec.Limits.CPUPeriodMicros)
	}
	if spec.Limits.MemorySwapBytes != spec.Limits.MemoryBytes {
		t.Fatalf("swap not disabled: %d != %d", spec.Limits.MemorySwapBytes, spec.Limits.MemoryBytes)
	}
}

func TestTranslate_ImageIsDigestPinned(t *testing.T) {
	p := parseFixture(t, "minimal.yaml")
	in := testInput(p)
	plan, err := Translate(in)
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	if !strings.Contains(plan.Containers[0].Spec.Image, "@sha256:") {
		t.Fatalf("Image: got %q, want digest-pinned", plan.Containers[0].Spec.Image)
	}
	// Missing resolved image is an error.
	in.ResolvedImages = map[string]string{}
	_, err = Translate(in)
	if err == nil || !strings.Contains(err.Error(), "no resolved image") {
		t.Fatalf("Translate: got %v, want missing image error", err)
	}
}

func TestTranslate_HealthyDepRequiresHealthcheck(t *testing.T) {
	yaml := []byte(`
services:
  web:
    image: nginx
    depends_on:
      db:
        condition: service_healthy
  db:
    image: postgres
`)
	p, err := compose.Parse(t.Context(), yaml, nil, "dep1")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	in := testInput(p)
	_, err = Translate(in)
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.InvalidCompose {
		t.Fatalf("Translate: got %v, want InvalidCompose", err)
	}
	if !strings.Contains(ae.Message, "web") || !strings.Contains(ae.Message, "db") {
		t.Fatalf("message %q does not name both services", ae.Message)
	}
}

func TestTranslate_VolumesCarryNoBogusQuotaOptions(t *testing.T) {
	p := parseFixture(t, "web_and_db.yaml")
	in := testInput(p)
	in.Ports[PortKey{Service: "web", Port: 80, Proto: "tcp"}] = 38080
	disk := int64(1 << 30)
	in.Limits.DiskBytes = &disk
	plan, err := Translate(in)
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	for _, v := range plan.Volumes {
		if len(v.Options) != 0 {
			t.Fatalf("volume %s Options: got %v, want empty (podman volume size opts break mounts; XFS prjquota enforces)", v.Name, v.Options)
		}
	}
	// Containers carry the IDMap (checked in HardeningDefaults); mounts
	// reference the named volume.
	for _, c := range plan.Containers {
		for _, m := range c.Spec.Mounts {
			if m.Source == "scagent-dep1-pgdata" && m.Type != "volume" {
				t.Fatalf("mount: got %+v, want volume type", m)
			}
		}
	}
}

func TestTranslate_Deterministic(t *testing.T) {
	p := parseFixture(t, "web_and_db.yaml")
	in := testInput(p)
	in.Ports[PortKey{Service: "web", Port: 80, Proto: "tcp"}] = 38080
	var first []byte
	for i := 0; i < 20; i++ {
		plan, err := Translate(in)
		if err != nil {
			t.Fatalf("Translate: %v", err)
		}
		got, err := json.Marshal(plan)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if i == 0 {
			first = got
			continue
		}
		if !bytes.Equal(first, got) {
			t.Fatalf("run %d differs from run 0", i)
		}
	}
}

func TestSpecHash_StableAcrossMapOrder(t *testing.T) {
	spec := podman.ContainerSpec{
		Name:  "c",
		Image: "img@sha256:abc",
		Env:   map[string]string{"A": "1", "B": "2", "C": "3"},
		Labels: map[string]string{
			LabelManaged: "true", LabelDeployment: "dep1", LabelService: "web",
			LabelRevision: "3", LabelSpecHash: "x",
		},
	}
	first := SpecHash(spec)
	for i := 0; i < 50; i++ {
		if got := SpecHash(spec); got != first {
			t.Fatalf("run %d: hash %q != %q", i, got, first)
		}
	}
}

func TestSpecHash_ChangesWhenEnvChanges(t *testing.T) {
	a := podman.ContainerSpec{Name: "c", Env: map[string]string{"A": "1"}}
	b := podman.ContainerSpec{Name: "c", Env: map[string]string{"A": "2"}}
	if SpecHash(a) == SpecHash(b) {
		t.Fatalf("hash must change when env changes")
	}
}

func TestSpecHash_IgnoresRevisionLabel(t *testing.T) {
	base := podman.ContainerSpec{
		Name: "c",
		Labels: map[string]string{
			LabelManaged: "true", LabelDeployment: "dep1", LabelService: "web",
		},
	}
	rev1 := base
	rev1.Labels[LabelRevision] = "1"
	rev2 := base
	rev2.Labels[LabelRevision] = "2"
	if SpecHash(rev1) != SpecHash(rev2) {
		t.Fatalf("hash must ignore the revision label")
	}
	// But a real change still changes the hash.
	changed := rev1
	changed.Env = map[string]string{"A": "1"}
	if SpecHash(rev1) == SpecHash(changed) {
		t.Fatalf("hash must change on real drift")
	}
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func profileProject(t *testing.T) Input {
	t.Helper()
	p, err := compose.Parse(t.Context(), []byte(`
services:
  ws:
    image: nginx
    shm_size: 1g
  app:
    image: nginx
  plain:
    image: nginx
`), nil, "dep1")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	in := testInput(p)
	in.IDMap = podman.IDMap{HostBase: 1_000_000, Size: 5 * UserNSBlock}
	in.Profiles = map[string]ServiceProfile{"ws": {Nested: true}, "app": {AllowSetuid: true}}
	in.Nested = NestedSettings{PidsLimit: 4096}
	return in
}

func TestTranslate_Profiles(t *testing.T) {
	plan, err := Translate(profileProject(t))
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	specs := map[string]podman.ContainerSpec{}
	for _, c := range plan.Containers {
		specs[c.Service] = c.Spec
	}
	ws, app, plain := specs["ws"], specs["app"], specs["plain"]
	if ws.NoNewPrivileges || app.NoNewPrivileges || !plain.NoNewPrivileges {
		t.Fatalf("no_new_privileges ws=%v app=%v plain=%v, want false,false,true", ws.NoNewPrivileges, app.NoNewPrivileges, plain.NoNewPrivileges)
	}
	if !contains(ws.CapAdd, "SYS_ADMIN") || contains(app.CapAdd, "SYS_ADMIN") || contains(plain.CapAdd, "SYS_ADMIN") {
		t.Fatalf("SYS_ADMIN only for the nested service: ws=%v app=%v", ws.CapAdd, app.CapAdd)
	}
	if len(ws.Devices) != 2 || ws.Security == nil || !ws.Security.LabelDisable || len(ws.Security.Unmask) != 1 || ws.Limits.PidsLimit != 4096 {
		t.Fatalf("nested spec = devices %v security %+v pids %d", ws.Devices, ws.Security, ws.Limits.PidsLimit)
	}
	if len(app.Devices) != 0 || app.Security != nil {
		t.Fatalf("setuid service must keep default confinement: %v %+v", app.Devices, app.Security)
	}
	if ws.Env[EnvNestedSubIDStart] != "65536" || ws.Env[EnvNestedSubIDCount] != "262144" {
		t.Fatalf("subid env = %v", ws.Env)
	}
	if _, ok := plain.Env[EnvNestedSubIDStart]; ok {
		t.Fatal("subid env only for nested services")
	}
	if ws.ShmSizeBytes != 1<<30 || plain.ShmSizeBytes != 0 {
		t.Fatalf("shm = %d/%d", ws.ShmSizeBytes, plain.ShmSizeBytes)
	}
	// Every service shares the deployment's (extended) map.
	if plain.IDMap.Size != 5*UserNSBlock {
		t.Fatalf("idmap = %+v", plain.IDMap)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
