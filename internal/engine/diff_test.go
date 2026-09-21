// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/internal/compose"
	"github.com/RestlessDev/simple-container-agent/code/internal/compose/translate"
	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// envCompose interpolates APP_ENV into the web service, so an env
// change shows up in the container spec.
const envCompose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    environment:
      APP_ENV: ${APP_ENV}
  db:
    image: docker.io/library/postgres:16
`

// diffReq is a request over envCompose with the given env and images.
func diffReq(id, appEnv string, images map[string]string) apitypes.DeploymentRequest {
	req := depReq(id, false)
	req.Compose = envCompose
	req.Env = map[string]string{"APP_ENV": appEnv}
	req.Services = map[string]apitypes.ServiceOverlay{}
	req.Resources = nil
	req.Hostnames = nil
	req.Labels = nil
	_ = images
	return req
}

// planFor builds the plan of a request (zero ports, original images)
// — enough for diff tests, which compare spec-hash labels.
func planFor(t *testing.T, env *testEnv, req apitypes.DeploymentRequest, images map[string]string) *translate.Plan {
	t.Helper()
	r := &run{e: env.e, ctx: context.Background(), depID: req.DeploymentID, req: req}
	vars := make(map[string]string, len(req.Env))
	for k, v := range req.Env {
		vars[k] = v
	}
	project, err := compose.Parse(context.Background(), []byte(req.Compose), vars, req.DeploymentID)
	if err != nil {
		t.Fatalf("compose.Parse: %v", err)
	}
	r.project = project
	r.envVars = vars
	if err := env.e.normalizeProject(r); err != nil {
		t.Fatalf("normalizeProject: %v", err)
	}
	portsMap := map[translate.PortKey]int{}
	for _, svc := range project.Services {
		for _, pp := range svc.Ports {
			portsMap[translate.PortKey{Service: svc.Name, Port: pp.Target, Proto: pp.Protocol}] = 0
		}
	}
	if images == nil {
		images = map[string]string{}
		for _, svc := range project.Services {
			images[svc.Name] = svc.Image
		}
	}
	plan, err := translate.Translate(translate.Input{
		DeploymentID:   req.DeploymentID,
		Revision:       1,
		Project:        project,
		Ports:          portsMap,
		Limits:         stackDisk(req),
		ResolvedImages: images,
		Defaults:       env.e.deps.Cfg.Defaults,
		Log:            env.e.deps.Cfg.Logs,
	})
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	return plan
}

// runningFor marks every service of a plan as running in Podman.
func runningFor(plan *translate.Plan) map[string]podman.ContainerInfo {
	out := map[string]podman.ContainerInfo{}
	for _, cp := range plan.Containers {
		out[cp.Service] = podman.ContainerInfo{
			ID: "c-" + cp.Service, State: "running",
			Labels: map[string]string{serviceLabel: cp.Service},
		}
	}
	return out
}

// actionsOf returns the action per service of a diff.
func actionsOf(d Diff) map[string]string {
	out := map[string]string{}
	for _, ch := range d.Containers {
		out[ch.Service] = ch.Action
	}
	return out
}

func TestDiff_NoChangeKeepsEverything(t *testing.T) {
	env := newTestEngine(t)
	req := diffReq("app-1", "prod", nil)
	old := planFor(t, env, req, nil)
	new := planFor(t, env, req, nil)
	d := diffPlans(old, new, runningFor(old))
	for _, ch := range d.Containers {
		if ch.Action != "keep" {
			t.Fatalf("service %s action = %s, want keep", ch.Service, ch.Action)
		}
	}
	if len(d.Networks.Added)+len(d.Networks.Removed)+len(d.Volumes.Added)+len(d.Volumes.Removed) != 0 {
		t.Fatalf("unexpected resource diff: %+v", d)
	}
}

func TestDiff_EnvChangeRecreatesOnlyThatService(t *testing.T) {
	env := newTestEngine(t)
	old := planFor(t, env, diffReq("app-1", "prod", nil), nil)
	new := planFor(t, env, diffReq("app-1", "dev", nil), nil)
	d := diffPlans(old, new, runningFor(old))
	got := actionsOf(d)
	if got["web"] != "recreate" {
		t.Fatalf("web action = %s, want recreate", got["web"])
	}
	if got["db"] != "keep" {
		t.Fatalf("db action = %s, want keep", got["db"])
	}
	for _, ch := range d.Containers {
		if ch.Service == "web" && ch.Reason != "env" {
			t.Fatalf("web reason = %s, want env", ch.Reason)
		}
	}
}

func TestDiff_ImageDigestChangeRecreates(t *testing.T) {
	env := newTestEngine(t)
	req := diffReq("app-1", "prod", nil)
	old := planFor(t, env, req, map[string]string{
		"web": pinDigest("ghcr.io/acme/web:1.4", "sha256:aaaa"),
		"db":  "docker.io/library/postgres:16",
	})
	new := planFor(t, env, req, map[string]string{
		"web": pinDigest("ghcr.io/acme/web:1.4", "sha256:bbbb"),
		"db":  "docker.io/library/postgres:16",
	})
	d := diffPlans(old, new, runningFor(old))
	got := actionsOf(d)
	if got["web"] != "recreate" {
		t.Fatalf("web action = %s, want recreate", got["web"])
	}
	if got["db"] != "keep" {
		t.Fatalf("db action = %s, want keep", got["db"])
	}
	for _, ch := range d.Containers {
		if ch.Service == "web" && ch.Reason != "image" {
			t.Fatalf("web reason = %s, want image", ch.Reason)
		}
	}
}

func TestDiff_ServiceRemovedRemovesContainer(t *testing.T) {
	env := newTestEngine(t)
	old := planFor(t, env, diffReq("app-1", "prod", nil), nil)
	req := diffReq("app-1", "prod", nil)
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    environment:
      APP_ENV: ${APP_ENV}
`
	new := planFor(t, env, req, nil)
	d := diffPlans(old, new, runningFor(old))
	got := actionsOf(d)
	if got["db"] != "remove" {
		t.Fatalf("db action = %s, want remove", got["db"])
	}
	if got["web"] != "keep" {
		t.Fatalf("web action = %s, want keep", got["web"])
	}
}

func TestDiff_ServiceAddedCreates(t *testing.T) {
	env := newTestEngine(t)
	req := diffReq("app-1", "prod", nil)
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    environment:
      APP_ENV: ${APP_ENV}
`
	old := planFor(t, env, req, nil)
	new := planFor(t, env, diffReq("app-1", "prod", nil), nil)
	d := diffPlans(old, new, runningFor(old))
	got := actionsOf(d)
	if got["db"] != "create" {
		t.Fatalf("db action = %s, want create", got["db"])
	}
	if got["web"] != "keep" {
		t.Fatalf("web action = %s, want keep", got["web"])
	}
}

func TestDiff_DependencyRecreateCascades(t *testing.T) {
	env := newTestEngine(t)
	req := diffReq("app-1", "prod", nil)
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    depends_on:
      db:
        condition: service_started
    environment:
      APP_ENV: ${APP_ENV}
  db:
    image: docker.io/library/postgres:16
`
	old := planFor(t, env, req, nil)
	req2 := diffReq("app-1", "prod", nil)
	req2.Env = map[string]string{"APP_ENV": "prod", "DB_POOL": "10"}
	req2.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    depends_on:
      db:
        condition: service_started
    environment:
      APP_ENV: ${APP_ENV}
  db:
    image: docker.io/library/postgres:16
    environment:
      DB_POOL: ${DB_POOL}
`
	new := planFor(t, env, req2, nil)
	d := diffPlans(old, new, runningFor(old))
	got := actionsOf(d)
	// Recreating db does NOT force recreating web: only the service
	// whose own configuration changed is recreated (documented).
	if got["db"] != "recreate" {
		t.Fatalf("db action = %s, want recreate", got["db"])
	}
	if got["web"] != "keep" {
		t.Fatalf("web action = %s, want keep (no cascade)", got["web"])
	}
}

func TestDiff_VolumeRemovedFromComposeIsNotDeletedByDefault(t *testing.T) {
	env := newTestEngine(t)
	req := diffReq("app-1", "prod", nil)
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    environment:
      APP_ENV: ${APP_ENV}
    volumes:
      - pgdata:/data
volumes:
  pgdata: {}
`
	old := planFor(t, env, req, nil)
	req2 := diffReq("app-1", "prod", nil)
	req2.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    environment:
      APP_ENV: ${APP_ENV}
`
	new := planFor(t, env, req2, nil)
	d := diffPlans(old, new, runningFor(old))
	if len(d.Volumes.Removed) != 1 || d.Volumes.Removed[0] != "scagent-app-1-pgdata" {
		t.Fatalf("volumes.removed = %v, want [scagent-app-1-pgdata]", d.Volumes.Removed)
	}
	// The diff only reports; it never deletes.
	if len(d.Volumes.Added) != 0 {
		t.Fatalf("volumes.added = %v, want none", d.Volumes.Added)
	}
}

func TestDiff_NetworkChangeRecreatesAttachedServices(t *testing.T) {
	env := newTestEngine(t)
	req := diffReq("app-1", "prod", nil)
	req.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    networks: [default]
  db:
    image: docker.io/library/postgres:16
`
	old := planFor(t, env, req, nil)
	req2 := diffReq("app-1", "prod", nil)
	req2.Compose = `services:
  web:
    image: ghcr.io/acme/web:1.4
    networks: [internal]
  db:
    image: docker.io/library/postgres:16
networks:
  internal: {}
`
	new := planFor(t, env, req2, nil)
	d := diffPlans(old, new, runningFor(old))
	got := actionsOf(d)
	if got["web"] != "recreate" {
		t.Fatalf("web action = %s, want recreate", got["web"])
	}
	if got["db"] != "keep" {
		t.Fatalf("db action = %s, want keep", got["db"])
	}
}

func TestDiff_LabelOnlyChangeNoRecreate(t *testing.T) {
	env := newTestEngine(t)
	req := diffReq("app-1", "prod", nil)
	req.Labels = map[string]string{"tenant": "acme"}
	old := planFor(t, env, req, nil)
	req2 := diffReq("app-1", "prod", nil)
	req2.Labels = map[string]string{"tenant": "other"}
	new := planFor(t, env, req2, nil)
	d := diffPlans(old, new, runningFor(old))
	for _, ch := range d.Containers {
		if ch.Action != "keep" {
			t.Fatalf("service %s action = %s, want keep (labels are metadata)", ch.Service, ch.Action)
		}
	}
}
