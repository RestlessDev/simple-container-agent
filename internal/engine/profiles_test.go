// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/compose/translate"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// fakeGate opens the named features; closed ones report reason.
type fakeGate struct {
	open   map[string]bool
	reason string
}

func (g fakeGate) Feature(_ context.Context, name string) (bool, string) {
	if g.open[name] {
		return true, ""
	}
	return false, g.reason
}

func withProfile(req apitypes.DeploymentRequest, svc string, f func(*apitypes.ServiceOverlay)) apitypes.DeploymentRequest {
	services := map[string]apitypes.ServiceOverlay{}
	for k, v := range req.Services {
		services[k] = v
	}
	o := services[svc]
	f(&o)
	services[svc] = o
	req.Services = services
	return req
}

func nestedReq() apitypes.DeploymentRequest {
	return withProfile(happyReq(), "web", func(o *apitypes.ServiceOverlay) { o.Profile = apitypes.ProfileNested })
}

func violationRules(t *testing.T, ed apitypes.ErrorDetail) []string {
	t.Helper()
	raw, _ := ed.Details["violations"].([]any)
	var out []string
	for _, v := range raw {
		m, _ := v.(map[string]any)
		out = append(out, m["rule"].(string))
		if msg, _ := m["message"].(string); msg == "" {
			t.Fatalf("violation without message: %v", m)
		}
	}
	return out
}

func TestNestedProfile_RefusedWhenGateClosed(t *testing.T) {
	env := newTestEngine(t)
	env.e.deps.Features = fakeGate{reason: "not enabled in fleet config"}
	op := createAndWait(t, env, nestedReq())
	ed := opError(t, op)
	if ed.Code != apierr.PolicyViolation || !slices.Contains(violationRules(t, ed), apitypes.RuleNestedNotAllowed) {
		t.Fatalf("error = %+v, want policy_violation nested_not_allowed", ed)
	}
	// The dry run names the failed gate.
	res, err := env.e.DryRun(context.Background(), nestedReq())
	if err != nil {
		t.Fatal(err)
	}
	if res.Valid || len(res.Violations) != 1 || !strings.Contains(res.Violations[0].Message, "not enabled in fleet config") {
		t.Fatalf("dry run = %+v", res)
	}
}

func TestNestedProfile_AppliedWhenAllowed(t *testing.T) {
	env := newTestEngine(t)
	env.e.deps.Features = fakeGate{open: map[string]bool{FeatureNestedContainers: true}}
	if op := createAndWait(t, env, nestedReq()); op.State != apitypes.OpSucceeded {
		t.Fatalf("create = %s %s", op.State, op.ErrorJSON)
	}
	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatal(err)
	}
	if dep.IDMapBlocks != 5 {
		t.Fatalf("idmap blocks = %d, want 5", dep.IDMapBlocks)
	}
	web, ok := env.fake.SpecFor("scagent-app-1-web-1")
	if !ok {
		t.Fatal("web spec missing")
	}
	db, _ := env.fake.SpecFor("scagent-app-1-db-1")
	if web.NoNewPrivileges || !slices.Contains(web.CapAdd, "SYS_ADMIN") || len(web.Devices) != 2 || web.Security == nil {
		t.Fatalf("web spec = nnp %v caps %v devices %v sec %+v", web.NoNewPrivileges, web.CapAdd, web.Devices, web.Security)
	}
	if web.IDMap.Size != 5*translate.UserNSBlock || db.IDMap != web.IDMap {
		t.Fatalf("idmaps web %+v db %+v", web.IDMap, db.IDMap)
	}
	if !db.NoNewPrivileges || slices.Contains(db.CapAdd, "SYS_ADMIN") {
		t.Fatalf("db must keep the default hardening: %+v", db)
	}
	if web.Env[translate.EnvNestedSubIDCount] != "262144" {
		t.Fatalf("subid env = %v", web.Env)
	}
}

func TestAllowSetuid_Gates(t *testing.T) {
	req := withProfile(happyReq(), "web", func(o *apitypes.ServiceOverlay) { v := true; o.AllowSetuid = &v })
	env := newTestEngine(t)
	env.e.deps.Features = fakeGate{reason: "disabled in local config"}
	ed := opError(t, createAndWait(t, env, req))
	if !slices.Contains(violationRules(t, ed), apitypes.RuleSetuidNotAllowed) {
		t.Fatalf("error = %+v, want setuid_not_allowed", ed)
	}

	env = newTestEngine(t)
	env.e.deps.Features = fakeGate{open: map[string]bool{FeatureAllowSetuid: true}}
	if op := createAndWait(t, env, req); op.State != apitypes.OpSucceeded {
		t.Fatalf("create = %s %s", op.State, op.ErrorJSON)
	}
	web, _ := env.fake.SpecFor("scagent-app-1-web-1")
	if web.NoNewPrivileges || web.Security != nil || slices.Contains(web.CapAdd, "SYS_ADMIN") {
		t.Fatalf("setuid spec = %+v", web)
	}
	if dep, _ := env.st.GetDeployment(context.Background(), "app-1"); dep.IDMapBlocks != 1 {
		t.Fatalf("setuid alone must not widen the idmap: %d", dep.IDMapBlocks)
	}
}

func TestShmSize_CheckedAgainstOverlayMemory(t *testing.T) {
	env := newTestEngine(t)
	req := happyReq() // web gets 1 GiB from the overlay
	req.Compose = strings.Replace(req.Compose, "    image: ghcr.io/acme/web:1.4\n", "    image: ghcr.io/acme/web:1.4\n    shm_size: 2g\n", 1)
	ed := opError(t, createAndWait(t, env, req))
	if !slices.Contains(violationRules(t, ed), apitypes.RuleShmExceedsMemory) {
		t.Fatalf("error = %+v, want shm_exceeds_memory", ed)
	}
	req.Compose = strings.Replace(req.Compose, "shm_size: 2g", "shm_size: 3g", 1)
	ed = opError(t, createAndWait(t, env, req))
	if !slices.Contains(violationRules(t, ed), apitypes.RuleShmTooLarge) {
		t.Fatalf("error = %+v, want shm_too_large (local cap 2 GiB)", ed)
	}
	req.Compose = strings.Replace(req.Compose, "shm_size: 3g", "shm_size: 512m", 1)
	if op := createAndWait(t, env, req); op.State != apitypes.OpSucceeded {
		t.Fatalf("create = %s %s", op.State, op.ErrorJSON)
	}
	if web, _ := env.fake.SpecFor("scagent-app-1-web-1"); web.ShmSizeBytes != 512<<20 {
		t.Fatalf("shm = %d", web.ShmSizeBytes)
	}
}

func TestUpdate_AddingNestedGrowsIDMapInPlace(t *testing.T) {
	env := newTestEngine(t)
	env.e.deps.Features = fakeGate{open: map[string]bool{FeatureNestedContainers: true}}
	createAndWait(t, env, envReq("app-1", true, "prod"))
	before, _ := env.st.GetDeployment(context.Background(), "app-1")
	req := withProfile(envReq("app-1", true, "prod"), "web", func(o *apitypes.ServiceOverlay) { o.Profile = apitypes.ProfileNested })
	if op := updateAndWait(t, env, "app-1", req, UpdateOptions{}); op.State != apitypes.OpSucceeded {
		t.Fatalf("update = %s %s", op.State, op.ErrorJSON)
	}
	after, _ := env.st.GetDeployment(context.Background(), "app-1")
	if after.IDMapIndex != before.IDMapIndex || after.IDMapBlocks != 5 {
		t.Fatalf("idmap %d/%d -> %d/%d", before.IDMapIndex, before.IDMapBlocks, after.IDMapIndex, after.IDMapBlocks)
	}
	if web, _ := env.fake.SpecFor("scagent-app-1-web-1"); web.IDMap.Size != 5*translate.UserNSBlock || !slices.Contains(web.CapAdd, "SYS_ADMIN") {
		t.Fatalf("web after update = %+v", web)
	}
}

func TestUpdate_AddingNestedRefusedWhenRangeTaken(t *testing.T) {
	env := newTestEngine(t)
	env.e.deps.Features = fakeGate{open: map[string]bool{FeatureNestedContainers: true}}
	createAndWait(t, env, envReq("app-1", true, "prod"))
	createAndWait(t, env, envReq("app-2", true, "prod")) // takes the next block
	req := withProfile(envReq("app-1", true, "prod"), "web", func(o *apitypes.ServiceOverlay) { o.Profile = apitypes.ProfileNested })
	ed := opError(t, updateAndWait(t, env, "app-1", req, UpdateOptions{}))
	if ed.Code != apierr.Conflict || ed.Details["reason"] != "idmap_range" {
		t.Fatalf("error = %+v, want conflict idmap_range", ed)
	}
}

func builderReq() apitypes.DeploymentRequest {
	return withProfile(happyReq(), "web", func(o *apitypes.ServiceOverlay) { o.Profile = apitypes.ProfileBuilder })
}

func TestBuilderProfile_RefusedWhenGateClosed(t *testing.T) {
	env := newTestEngine(t)
	// The nested gate does not open the builder profile.
	env.e.deps.Features = fakeGate{open: map[string]bool{FeatureNestedContainers: true}, reason: "disabled in local config"}
	ed := opError(t, createAndWait(t, env, builderReq()))
	if ed.Code != apierr.PolicyViolation || !slices.Contains(violationRules(t, ed), apitypes.RuleBuilderNotAllowed) {
		t.Fatalf("error = %+v, want policy_violation builder_not_allowed", ed)
	}
}

// The builder profile adds two capabilities and its AppArmor profile to
// the one service that asked, and changes nothing else.
func TestBuilderProfile_LoosensOnlyWhatBuildahNeeds(t *testing.T) {
	env := newTestEngine(t)
	env.e.deps.Features = fakeGate{open: map[string]bool{FeatureImageBuilds: true}}
	env.e.deps.BuilderAppArmorProfile = "scagent-builder"
	if op := createAndWait(t, env, builderReq()); op.State != apitypes.OpSucceeded {
		t.Fatalf("create = %s %s", op.State, op.ErrorJSON)
	}
	web, _ := env.fake.SpecFor("scagent-app-1-web-1")
	db, _ := env.fake.SpecFor("scagent-app-1-db-1")
	if !slices.Contains(web.CapAdd, "SYS_CHROOT") || !slices.Contains(web.CapAdd, "SETFCAP") || slices.Contains(web.CapAdd, "SYS_ADMIN") {
		t.Fatalf("web caps = %v", web.CapAdd)
	}
	sec := web.Security
	if sec == nil || sec.AppArmorProfile != "scagent-builder" || sec.LabelDisable || sec.SeccompProfilePath != "" || len(sec.Unmask) != 0 {
		t.Fatalf("web security = %+v", sec)
	}
	if !web.NoNewPrivileges || len(web.Devices) != 0 || web.IDMap.Size != translate.UserNSBlock {
		t.Fatalf("web nnp %v devices %v idmap %+v", web.NoNewPrivileges, web.Devices, web.IDMap)
	}
	if db.Security != nil || slices.Contains(db.CapAdd, "SETFCAP") {
		t.Fatalf("db must keep the default hardening: %+v", db)
	}
}
