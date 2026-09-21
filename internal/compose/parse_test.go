// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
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

func mustParse(t *testing.T, yaml []byte, vars map[string]string, name string) *Project {
	t.Helper()
	p, err := Parse(context.Background(), yaml, vars, name)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return p
}

func TestParse_Minimal(t *testing.T) {
	p := mustParse(t, fixture(t, "minimal.yaml"), nil, "minimal")
	if p.Name != "minimal" {
		t.Fatalf("Name: got %q, want minimal", p.Name)
	}
	if len(p.Services) != 1 {
		t.Fatalf("Services: got %d, want 1", len(p.Services))
	}
	s := p.Services[0]
	if s.Name != "web" || s.Image != "nginx:1.27" {
		t.Fatalf("service: got %+v", s)
	}
	if len(p.Networks) != 1 || p.Networks[0].Name != "default" {
		t.Fatalf("Networks: got %+v, want implicit default", p.Networks)
	}
	if len(p.Volumes) != 0 || len(p.Secrets) != 0 {
		t.Fatalf("Volumes/Secrets: got %+v / %+v, want empty", p.Volumes, p.Secrets)
	}
}

func TestParse_Full(t *testing.T) {
	p := mustParse(t, fixture(t, "full.yaml"), map[string]string{"DB_PASSWORD": "s3cret"}, "full")
	got, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	testutil.Golden(t, "full", got)
}

func TestParse_ShortAndLongPortSyntax(t *testing.T) {
	p := mustParse(t, fixture(t, "short_syntax.yaml"), nil, "ports")
	s := p.Services[0]
	want := []Port{
		{Target: 80, Published: 8080, Protocol: "tcp"},
		{Target: 53, Published: 53, Protocol: "udp"},
		{Target: 80, Protocol: "tcp"},
		{Target: 443, Published: 8443, Protocol: "tcp"},
	}
	for i := 8000; i <= 8010; i++ {
		want = append(want, Port{Target: i, Published: i, Protocol: "tcp"})
	}
	if len(s.Ports) != len(want) {
		t.Fatalf("Ports: got %d, want %d", len(s.Ports), len(want))
	}
	for i := range want {
		if s.Ports[i] != want[i] {
			t.Fatalf("Ports[%d]: got %+v, want %+v", i, s.Ports[i], want[i])
		}
	}
}

func TestParse_VolumeShortSyntax(t *testing.T) {
	yaml := []byte(`
volumes:
  db: {}
services:
  web:
    image: nginx
    volumes:
      - db:/var/lib/x:ro
      - ./rel:/x
      - /abs:/y
      - type: tmpfs
        target: /tmp
`)
	p := mustParse(t, yaml, nil, "vols")
	s := p.Services[0]
	want := []ServiceVolume{
		{Type: "volume", Source: "db", Target: "/var/lib/x", ReadOnly: true},
		{Type: "bind", Source: "./rel", Target: "/x"},
		{Type: "bind", Source: "/abs", Target: "/y"},
		{Type: "tmpfs", Source: "", Target: "/tmp"},
	}
	if len(s.Volumes) != len(want) {
		t.Fatalf("Volumes: got %d, want %d", len(s.Volumes), len(want))
	}
	for i := range want {
		if s.Volumes[i] != want[i] {
			t.Fatalf("Volumes[%d]: got %+v, want %+v", i, s.Volumes[i], want[i])
		}
	}
}

func TestParse_EnvListAndMapForms(t *testing.T) {
	yaml := []byte(`
services:
  listform:
    image: nginx
    environment:
      - FOO=bar
      - BAZ
  mapform:
    image: nginx
    environment:
      QUX: quux
`)
	p := mustParse(t, yaml, map[string]string{"BAZ": "fromvars"}, "env")
	byName := map[string]Service{}
	for _, s := range p.Services {
		byName[s.Name] = s
	}
	list := byName["listform"]
	wantList := map[string]string{"FOO": "bar", "BAZ": "fromvars"}
	if len(list.Environment) != len(wantList) {
		t.Fatalf("listform Environment: got %v, want %v", list.Environment, wantList)
	}
	for k, v := range wantList {
		if list.Environment[k] != v {
			t.Fatalf("listform Environment[%s]: got %q, want %q", k, list.Environment[k], v)
		}
	}
	mapf := byName["mapform"]
	if mapf.Environment["QUX"] != "quux" {
		t.Fatalf("mapform Environment: got %v", mapf.Environment)
	}
}

func TestParse_Interpolation(t *testing.T) {
	p := mustParse(t, fixture(t, "interp.yaml"), map[string]string{"A": "hello"}, "interp")
	s := p.Services[0]
	want := map[string]string{"A": "hello", "B": "def", "C": "$HOME", "D": "hello"}
	if len(s.Environment) != len(want) {
		t.Fatalf("Environment: got %v, want %v", s.Environment, want)
	}
	for k, v := range want {
		if s.Environment[k] != v {
			t.Fatalf("Environment[%s]: got %q, want %q", k, s.Environment[k], v)
		}
	}
}

func TestParse_InterpolationRequiredVarMissing(t *testing.T) {
	yaml := []byte(`
services:
  web:
    image: nginx
    environment:
      D: ${A:?missing A}
`)
	_, err := Parse(context.Background(), yaml, nil, "interp")
	var ae *apierr.Error
	if !errors.As(err, &ae) {
		t.Fatalf("Parse: got %v, want *apierr.Error", err)
	}
	if ae.Code != apierr.InvalidCompose {
		t.Fatalf("code: got %q, want %q", ae.Code, apierr.InvalidCompose)
	}
	if !strings.Contains(ae.Message, "A") {
		t.Fatalf("message %q does not name the missing variable", ae.Message)
	}
}

func TestParse_InterpolationUsesOnlyGivenVars(t *testing.T) {
	t.Setenv("SCA_COMPOSE_TEST_VAR", "leak")
	yaml := []byte(`
services:
  web:
    image: nginx
    environment:
      LEAK: ${SCA_COMPOSE_TEST_VAR}
      FALLBACK: ${SCA_COMPOSE_TEST_VAR:-fallback}
`)
	p := mustParse(t, yaml, nil, "env")
	s := p.Services[0]
	if s.Environment["LEAK"] != "" {
		t.Fatalf("LEAK: got %q, want empty (agent env must not be visible)", s.Environment["LEAK"])
	}
	if s.Environment["FALLBACK"] != "fallback" {
		t.Fatalf("FALLBACK: got %q, want fallback", s.Environment["FALLBACK"])
	}
}

func TestParse_Anchors(t *testing.T) {
	p := mustParse(t, fixture(t, "anchors.yaml"), nil, "anchors")
	if len(p.Services) != 2 {
		t.Fatalf("Services: got %d, want 2", len(p.Services))
	}
	for _, s := range p.Services {
		if s.Image != "nginx" {
			t.Fatalf("%s Image: got %q, want nginx", s.Name, s.Image)
		}
		if s.Labels["app"] != "web" {
			t.Fatalf("%s Labels: got %v", s.Name, s.Labels)
		}
	}
}

func TestParse_DependsOnListAndMapForms(t *testing.T) {
	yaml := []byte(`
services:
  web:
    image: nginx
    depends_on:
      - db
      - cache
  db:
    image: postgres
  cache:
    image: redis
`)
	p := mustParse(t, yaml, nil, "deps")
	var web Service
	for _, s := range p.Services {
		if s.Name == "web" {
			web = s
		}
	}
	want := map[string]Condition{"db": "service_started", "cache": "service_started"}
	if len(web.DependsOn) != len(want) {
		t.Fatalf("DependsOn: got %v, want %v", web.DependsOn, want)
	}
	for k, v := range want {
		if web.DependsOn[k] != v {
			t.Fatalf("DependsOn[%s]: got %q, want %q", k, web.DependsOn[k], v)
		}
	}
}

func TestParse_DurationsAndByteSizes(t *testing.T) {
	yaml := []byte(`
services:
  web:
    image: nginx
    mem_limit: 512m
    stop_grace_period: 1m30s
    healthcheck:
      test: ["CMD", "true"]
      interval: 30s
      timeout: 5s
  db:
    image: postgres
    mem_limit: 1g
`)
	p := mustParse(t, yaml, nil, "sizes")
	var web, db Service
	for _, s := range p.Services {
		switch s.Name {
		case "web":
			web = s
		case "db":
			db = s
		}
	}
	if web.MemLimit != 512*1024*1024 {
		t.Fatalf("web MemLimit: got %d, want %d", web.MemLimit, 512*1024*1024)
	}
	if web.StopGracePeriod != 90*time.Second {
		t.Fatalf("web StopGracePeriod: got %v, want 1m30s", web.StopGracePeriod)
	}
	if web.Healthcheck == nil || web.Healthcheck.Interval != 30*time.Second || web.Healthcheck.Timeout != 5*time.Second {
		t.Fatalf("web Healthcheck: got %+v", web.Healthcheck)
	}
	if db.MemLimit != 1<<30 {
		t.Fatalf("db MemLimit: got %d, want %d", db.MemLimit, 1<<30)
	}
}

func TestParse_DeployLimitsAlias(t *testing.T) {
	yaml := []byte(`
services:
  web:
    image: nginx
    deploy:
      resources:
        limits:
          memory: 1g
          cpus: "0.5"
          pids: 100
`)
	p := mustParse(t, yaml, nil, "deploy")
	s := p.Services[0]
	if s.MemLimit != 1<<30 {
		t.Fatalf("MemLimit: got %d, want %d", s.MemLimit, 1<<30)
	}
	if s.CPUs != 0.5 {
		t.Fatalf("CPUs: got %v, want 0.5", s.CPUs)
	}
	if s.PidsLimit != 100 {
		t.Fatalf("PidsLimit: got %d, want 100", s.PidsLimit)
	}
}

func TestParse_DeployLimitsConflict(t *testing.T) {
	yaml := []byte(`
services:
  web:
    image: nginx
    mem_limit: 512m
    deploy:
      resources:
        limits:
          memory: 1g
`)
	_, err := Parse(context.Background(), yaml, nil, "deploy")
	var ae *apierr.Error
	if !errors.As(err, &ae) {
		t.Fatalf("Parse: got %v, want *apierr.Error", err)
	}
	if ae.Code != apierr.InvalidCompose {
		t.Fatalf("code: got %q, want %q", ae.Code, apierr.InvalidCompose)
	}
}

func TestParse_UnknownServiceKeyRecordedInUnsupported(t *testing.T) {
	yaml := []byte(`
services:
  web:
    image: nginx
    dns:
      - 1.1.1.1
    ulimits:
      nofile: 1024
    deploy:
      replicas: 2
      resources:
        limits:
          memory: 1g
        reservations:
          memory: 256m
`)
	p := mustParse(t, yaml, nil, "unsup")
	var web Service
	for _, s := range p.Services {
		if s.Name == "web" {
			web = s
		}
	}
	want := []string{
		"services.web.deploy.replicas",
		"services.web.deploy.resources.reservations.memory",
		"services.web.dns",
		"services.web.ulimits",
	}
	if len(web.Unsupported) != len(want) {
		t.Fatalf("Unsupported: got %v, want %v", web.Unsupported, want)
	}
	for i := range want {
		if web.Unsupported[i] != want[i] {
			t.Fatalf("Unsupported[%d]: got %q, want %q", i, web.Unsupported[i], want[i])
		}
	}
}

func TestParse_InvalidYAMLError(t *testing.T) {
	_, err := Parse(context.Background(), fixture(t, "bad_yaml.yaml"), nil, "bad")
	var ae *apierr.Error
	if !errors.As(err, &ae) {
		t.Fatalf("Parse: got %v, want *apierr.Error", err)
	}
	if ae.Code != apierr.InvalidCompose {
		t.Fatalf("code: got %q, want %q", ae.Code, apierr.InvalidCompose)
	}
	if !strings.Contains(ae.Message, "line") {
		t.Fatalf("message %q does not contain a line number", ae.Message)
	}
	if strings.Contains(ae.Message, "unclosed") {
		t.Fatalf("message %q contains the document body", ae.Message)
	}
	if _, ok := ae.Details["line"]; !ok {
		t.Fatalf("details %v do not carry a line", ae.Details)
	}
}

func TestParse_ProjectNameValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		ok   bool
	}{
		{"good", true},
		{"9good", true},
		{"a-b_c", true},
		{"a", true},
		{strings.Repeat("a", 63), true},
		{strings.Repeat("a", 64), false},
		{"Bad_Name", false},
		{"myName", false},
		{"-lead", false},
		{"_lead", false},
		{"has space", false},
		{"", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(context.Background(), fixture(t, "minimal.yaml"), nil, tc.name)
			if tc.ok && err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if !tc.ok {
				var ae *apierr.Error
				if !errors.As(err, &ae) || ae.Code != apierr.InvalidCompose {
					t.Fatalf("Parse: got %v, want InvalidCompose", err)
				}
			}
		})
	}
}

func TestParse_SizeLimit(t *testing.T) {
	big := bytes.Repeat([]byte("a"), 300<<10)
	yaml := append([]byte("services:\n  web:\n    image: "), big...)
	_, err := Parse(context.Background(), yaml, nil, "big")
	var ae *apierr.Error
	if !errors.As(err, &ae) {
		t.Fatalf("Parse: got %v, want *apierr.Error", err)
	}
	if ae.Code != apierr.InvalidCompose {
		t.Fatalf("code: got %q, want %q", ae.Code, apierr.InvalidCompose)
	}
	if !strings.Contains(ae.Message, "256 KiB") {
		t.Fatalf("message %q does not mention the size limit", ae.Message)
	}
}

func TestParse_DeterministicOrder(t *testing.T) {
	yaml := fixture(t, "full.yaml")
	vars := map[string]string{"DB_PASSWORD": "s3cret"}
	var first []byte
	for i := 0; i < 20; i++ {
		p := mustParse(t, yaml, vars, "full")
		got, err := json.Marshal(p)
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
