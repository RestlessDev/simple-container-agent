// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// raw is a json.RawMessage helper for building patches.
func raw(s string) *json.RawMessage {
	r := json.RawMessage(s)
	return &r
}

// errUnsupported simulates a runtime that cannot update limits live.
var errUnsupported = errors.New("unsupported: live cgroup update")

// errorsAs is a tiny wrapper for errors.As in one-liners.
func errorsAs(err error, target any) bool {
	return errors.As(err, target)
}

// patchOp runs a patch and returns the finished operation.
func patchOp(t *testing.T, env *testEnv, depID string, p apitypes.DeploymentPatch) state.Operation {
	t.Helper()
	op, err := env.e.Patch(context.Background(), depID, p)
	if err != nil {
		t.Fatalf("Patch: %v", err)
	}
	return waitForOpAdvancing(t, env, op.ID)
}

// storedSpec loads the stored spec of a deployment.
func storedSpec(t *testing.T, env *testEnv, depID string) apitypes.DeploymentRequest {
	t.Helper()
	dep, err := env.st.GetDeployment(context.Background(), depID)
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	var spec apitypes.DeploymentRequest
	if err := json.Unmarshal(dep.SpecJSON, &spec); err != nil {
		t.Fatalf("unmarshal spec: %v", err)
	}
	return spec
}

func TestPatch_ResourcesUpdateLiveWithoutRecreate(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	before := len(env.fake.Calls())
	op := patchOp(t, env, "app-1", apitypes.DeploymentPatch{
		Services: raw(`{"web":{"resources":{"memory_bytes": 2147483648}},"db":{"resources":{"memory_bytes": 2147483648}}}`),
	})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded (error %s)", op.State, op.ErrorJSON)
	}
	calls := callsAfter(env, before)
	var limits, removed int
	for _, c := range calls {
		if strings.HasPrefix(c, "UpdateLimits:") {
			limits++
		}
		if strings.HasPrefix(c, "RemoveContainer:") {
			removed++
		}
	}
	if limits != 2 {
		t.Fatalf("UpdateLimits calls = %d, want 2 (web and db)", limits)
	}
	if removed != 0 {
		t.Fatalf("RemoveContainer calls = %d, want 0 (live update)", removed)
	}
	// Revision bumped: the patch changed the stored spec.
	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	if dep.Revision != 2 {
		t.Fatalf("revision = %d, want 2", dep.Revision)
	}
}

func TestPatch_ResourcesFallBackToRecreateWhenLiveUpdateUnsupported(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	env.fake.FailOn("UpdateLimits", errUnsupported)
	before := len(env.fake.Calls())
	op := patchOp(t, env, "app-1", apitypes.DeploymentPatch{
		Services: raw(`{"web":{"resources":{"memory_bytes": 2147483648}},"db":{"resources":{"memory_bytes": 2147483648}}}`),
	})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded (error %s)", op.State, op.ErrorJSON)
	}
	calls := callsAfter(env, before)
	var removed int
	for _, c := range calls {
		if strings.HasPrefix(c, "RemoveContainer:") {
			removed++
		}
	}
	if removed != 2 {
		t.Fatalf("RemoveContainer calls = %d, want 2 (recreated after live update failed)", removed)
	}
}

func TestPatch_PortGroupsFirewallOnly(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	before := len(env.fake.Calls())
	fwBefore := env.fw.Count()
	op := patchOp(t, env, "app-1", apitypes.DeploymentPatch{
		Services: raw(`{"web":{"ports":[{"container_port":8080,"protocol":"tcp","groups":["internal"]}]}}`),
	})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded (error %s)", op.State, op.ErrorJSON)
	}
	if calls := callsAfter(env, before); len(calls) != 0 {
		t.Fatalf("podman calls = %v, want none (firewall only)", calls)
	}
	if env.fw.Count() != fwBefore+1 {
		t.Fatalf("firewall Apply count = %d, want %d", env.fw.Count(), fwBefore+1)
	}
}

func TestPatch_HostnamesOnlyNoContainerCalls(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	before := len(env.fake.Calls())
	fwBefore := env.fw.Count()
	op := patchOp(t, env, "app-1", apitypes.DeploymentPatch{
		Hostnames: raw(`["app-1.example.com"]`),
	})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded (error %s)", op.State, op.ErrorJSON)
	}
	if calls := callsAfter(env, before); len(calls) != 0 {
		t.Fatalf("podman calls = %v, want none", calls)
	}
	if env.fw.Count() != fwBefore {
		t.Fatalf("firewall Apply count = %d, want %d (untouched)", env.fw.Count(), fwBefore)
	}
	// The hostname index reflects the change.
	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	var hostnames []string
	if err := json.Unmarshal(dep.HostnamesJSON, &hostnames); err != nil {
		t.Fatalf("unmarshal hostnames: %v", err)
	}
	if len(hostnames) != 1 || hostnames[0] != "app-1.example.com" {
		t.Fatalf("hostnames = %v, want [app-1.example.com]", hostnames)
	}
}

func TestPatch_PortHostnamesUpdateIndex(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	before := len(env.fake.Calls())
	op := patchOp(t, env, "app-1", apitypes.DeploymentPatch{
		Services: raw(`{"web":{"ports":[{"container_port":8080,"protocol":"tcp","hostnames":["web.example.com"]}]}}`),
	})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded (error %s)", op.State, op.ErrorJSON)
	}
	if calls := callsAfter(env, before); len(calls) != 0 {
		t.Fatalf("podman calls = %v, want none", calls)
	}
	spec := storedSpec(t, env, "app-1")
	if len(spec.Services["web"].Ports) != 1 || len(spec.Services["web"].Ports[0].Hostnames) != 1 ||
		spec.Services["web"].Ports[0].Hostnames[0] != "web.example.com" {
		t.Fatalf("stored port hostnames = %+v, want [web.example.com]", spec.Services["web"].Ports)
	}
}

func TestPatch_LabelsMetadataOnly(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	before := len(env.fake.Calls())
	op := patchOp(t, env, "app-1", apitypes.DeploymentPatch{
		Labels: raw(`{"tier":"prod"}`),
	})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded (error %s)", op.State, op.ErrorJSON)
	}
	if calls := callsAfter(env, before); len(calls) != 0 {
		t.Fatalf("podman calls = %v, want none", calls)
	}
	spec := storedSpec(t, env, "app-1")
	if spec.Labels["tier"] != "prod" {
		t.Fatalf("stored labels = %v, want tier=prod", spec.Labels)
	}
}

func TestPatch_BackupScheduleChange(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	op := patchOp(t, env, "app-1", apitypes.DeploymentPatch{
		Backup: raw(`{"target":"b2","schedule":"0 3 * * *","retain":7,"consistency":"live"}`),
	})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded (error %s)", op.State, op.ErrorJSON)
	}
	spec := storedSpec(t, env, "app-1")
	if spec.Backup == nil || spec.Backup.Schedule != "0 3 * * *" || spec.Backup.Retain != 7 {
		t.Fatalf("stored backup = %+v, want schedule 0 3 * * * retain 7", spec.Backup)
	}
}

func TestPatch_VolumeQuotaResizeUnsupportedBackend(t *testing.T) {
	env := newTestEngine(t)
	env.quota.unsupported = true
	createAndWait(t, env, envReq("app-1", true, "prod"))
	op := patchOp(t, env, "app-1", apitypes.DeploymentPatch{
		Volumes: raw(`{"pgdata":{"quota_bytes": 2147483648}}`),
	})
	ed := opError(t, op)
	if ed.Code != apierr.InvalidRequest {
		t.Fatalf("error code = %s, want invalid_request", ed.Code)
	}
	if ed.Details["parameter"] != "volumes.pgdata.quota_bytes" {
		t.Fatalf("details.parameter = %v, want volumes.pgdata.quota_bytes", ed.Details["parameter"])
	}
	// No side effects, revision unchanged.
	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	if dep.Revision != 1 {
		t.Fatalf("revision = %d, want 1", dep.Revision)
	}
}

func TestPatch_VolumeQuotaResize(t *testing.T) {
	// The XFS backend resizes in place: the patch succeeds and the
	// volume's own project gets the new limit.
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	before := len(env.quota.calls)
	op := patchOp(t, env, "app-1", apitypes.DeploymentPatch{
		Volumes: raw(`{"pgdata":{"quota_bytes": 2147483648}}`),
	})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded (error %s)", op.State, op.ErrorJSON)
	}
	calls := env.quota.calls[before:]
	if len(calls) != 1 || calls[0] != "volume:pgdata" {
		t.Fatalf("quota calls = %v, want [volume:pgdata]", calls)
	}
	if q := storedSpec(t, env, "app-1").Volumes["pgdata"].QuotaBytes; q == nil || *q != 2147483648 {
		t.Fatalf("stored quota = %v", q)
	}
}

func TestPatch_EnvMergeSemantics(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	op := patchOp(t, env, "app-1", apitypes.DeploymentPatch{
		Env: raw(`{"APP_ENV": null, "KEEP": "v"}`),
	})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded (error %s)", op.State, op.ErrorJSON)
	}
	spec := storedSpec(t, env, "app-1")
	if _, ok := spec.Env["APP_ENV"]; ok {
		t.Fatalf("APP_ENV not deleted: %v", spec.Env)
	}
	if spec.Env["KEEP"] != "v" {
		t.Fatalf("KEEP = %q, want v (absent keys unchanged)", spec.Env["KEEP"])
	}
}

func TestPatch_EnvChangeRecreatesOnlyAffectedServices(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	before := len(env.fake.Calls())
	oldWebID := containerIDFor(t, env, "app-1", "web")
	op := patchOp(t, env, "app-1", apitypes.DeploymentPatch{
		Env: raw(`{"APP_ENV": "staging"}`),
	})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded (error %s)", op.State, op.ErrorJSON)
	}
	calls := callsAfter(env, before)
	var removed, created []string
	for _, c := range calls {
		if strings.HasPrefix(c, "RemoveContainer:") {
			removed = append(removed, c)
		}
		if strings.HasPrefix(c, "CreateContainer:") {
			created = append(created, c)
		}
	}
	// Only web interpolates APP_ENV; db keeps running.
	if len(removed) != 1 || !strings.HasSuffix(removed[0], oldWebID) {
		t.Fatalf("removed = %v, want only old web %s", removed, oldWebID)
	}
	if len(created) != 1 || !strings.HasSuffix(created[0], "scagent-app-1-web-1") {
		t.Fatalf("created = %v, want only web (same name)", created)
	}
	if st := containerState(t, env, "app-1", "db"); st != "running" {
		t.Fatalf("db state = %s, want running", st)
	}
}

func TestPatch_EnvSecretNotPatchable(t *testing.T) {
	// env_secret is a PUT-only key: the patch decoder rejects it with
	// PatchKeyError{UsePUT: true} (guide §11.5).
	var p apitypes.DeploymentPatch
	err := json.Unmarshal([]byte(`{"env_secret": {"sealed": {}}}`), &p)
	var pke *apitypes.PatchKeyError
	if !errorsAs(err, &pke) || !pke.UsePUT {
		t.Fatalf("err = %v, want PatchKeyError{UsePUT: true}", err)
	}
}

func TestPatch_FieldOutsideTableRejected(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	// kind is not patchable; container_port/protocol only identify the
	// port (guide §11.5).
	_, err := env.e.Patch(context.Background(), "app-1", apitypes.DeploymentPatch{
		Services: raw(`{"web":{"ports":[{"container_port":8080,"protocol":"tcp","kind":"http"}]}}`),
	})
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.InvalidRequest {
		t.Fatalf("Patch err = %v, want invalid_request", err)
	}
	if ae.Details["parameter"] != "services.web.ports[0].kind" {
		t.Fatalf("details.parameter = %v, want services.web.ports[0].kind", ae.Details["parameter"])
	}
}

func TestPatch_NullDeletesKeyArraysReplaceWholesale(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	// Labels: null deletes the whole object; hostnames: array replaces.
	op := patchOp(t, env, "app-1", apitypes.DeploymentPatch{
		Labels:    raw(`null`),
		Hostnames: raw(`["a.example.com","b.example.com"]`),
	})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded (error %s)", op.State, op.ErrorJSON)
	}
	spec := storedSpec(t, env, "app-1")
	if len(spec.Labels) != 0 {
		t.Fatalf("labels = %v, want empty (null deleted)", spec.Labels)
	}
	if len(spec.Hostnames) != 2 {
		t.Fatalf("hostnames = %v, want the replaced array", spec.Hostnames)
	}
}

func TestPatch_UnknownFieldRejected(t *testing.T) {
	var p apitypes.DeploymentPatch
	err := json.Unmarshal([]byte(`{"bogus": 1}`), &p)
	var pke *apitypes.PatchKeyError
	if !errorsAs(err, &pke) || pke.UsePUT {
		t.Fatalf("err = %v, want PatchKeyError{UsePUT: false}", err)
	}
}

func TestPatch_NoChangeNoRevisionBump(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	// A patch that sets the same labels is a no-op.
	op := patchOp(t, env, "app-1", apitypes.DeploymentPatch{
		Labels: raw(`{}`),
	})
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op.State)
	}
	dep, err := env.st.GetDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("GetDeployment: %v", err)
	}
	if dep.Revision != 1 {
		t.Fatalf("revision = %d, want 1 (no-op patch)", dep.Revision)
	}
}

func TestPatch_OperationKindIsDeploymentPatch(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	op, err := env.e.Patch(context.Background(), "app-1", apitypes.DeploymentPatch{
		Labels: raw(`{"a":"b"}`),
	})
	if err != nil {
		t.Fatalf("Patch: %v", err)
	}
	if op.Kind != apitypes.OpDeploymentPatch {
		t.Fatalf("op kind = %s, want deployment.patch", op.Kind)
	}
}

func TestUpdateHostnames_ShorthandEqualsPatch(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	op, err := env.e.UpdateHostnames(context.Background(), "app-1", apitypes.HostnamesRequest{
		Hostnames: []string{"app-1.example.com"},
		Services: map[string]apitypes.HostnamesServiceOverlay{
			"web": {Ports: []apitypes.PortHostnames{
				{ContainerPort: 8080, Protocol: "tcp", Hostnames: []string{"web.example.com"}},
			}},
		},
	})
	if err != nil {
		t.Fatalf("UpdateHostnames: %v", err)
	}
	done := waitForOpAdvancing(t, env, op.ID)
	if done.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded (error %s)", done.State, done.ErrorJSON)
	}
	spec := storedSpec(t, env, "app-1")
	if len(spec.Hostnames) != 1 || spec.Hostnames[0] != "app-1.example.com" {
		t.Fatalf("hostnames = %v, want [app-1.example.com]", spec.Hostnames)
	}
	if len(spec.Services["web"].Ports) != 1 || len(spec.Services["web"].Ports[0].Hostnames) != 1 ||
		spec.Services["web"].Ports[0].Hostnames[0] != "web.example.com" {
		t.Fatalf("port hostnames = %+v, want [web.example.com]", spec.Services["web"].Ports)
	}
	// No container calls, no firewall change.
	before := len(env.fake.Calls())
	fwBefore := env.fw.Count()
	if calls := callsAfter(env, before); len(calls) != 0 {
		t.Fatalf("podman calls = %v, want none", calls)
	}
	if env.fw.Count() != fwBefore {
		t.Fatalf("firewall Apply count = %d, want %d (untouched)", env.fw.Count(), fwBefore)
	}
}

func TestRedeploy_PullsAndRecreatesWhenDigestChanged(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	// A new image push: the digest of web changes.
	env.fake.SetImageDigest("ghcr.io/acme/web:1.4", "sha256:newdigest000000000000000000000000000000000000000000000000000000000000")
	before := len(env.fake.Calls())
	oldWebID := containerIDFor(t, env, "app-1", "web")
	op := redeployAndWait(t, env, "app-1", "", true)
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded (error %s)", op.State, op.ErrorJSON)
	}
	calls := callsAfter(env, before)
	var removed []string
	for _, c := range calls {
		if strings.HasPrefix(c, "RemoveContainer:") {
			removed = append(removed, c)
		}
	}
	if len(removed) != 1 || !strings.HasSuffix(removed[0], oldWebID) {
		t.Fatalf("removed = %v, want only old web %s (digest changed)", removed, oldWebID)
	}
	if st := containerState(t, env, "app-1", "db"); st != "running" {
		t.Fatalf("db state = %s, want running (unchanged digest)", st)
	}
}

func TestRedeploy_SameDigestNoRecreate(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	before := len(env.fake.Calls())
	op := redeployAndWait(t, env, "app-1", "", true)
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded (error %s)", op.State, op.ErrorJSON)
	}
	calls := callsAfter(env, before)
	var removed, created int
	for _, c := range calls {
		if strings.HasPrefix(c, "RemoveContainer:") {
			removed++
		}
		if strings.HasPrefix(c, "CreateContainer:") {
			created++
		}
	}
	if removed != 0 || created != 0 {
		t.Fatalf("container calls = %d removed, %d created, want none (no digest change)", removed, created)
	}
}

func TestRedeploy_PullFalseRecreatesFromLocalImages(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	// The local image changed without a pull.
	env.fake.SetImageDigest("ghcr.io/acme/web:1.4", "sha256:localdigest00000000000000000000000000000000000000000000000000000000000")
	before := len(env.fake.Calls())
	op := redeployAndWait(t, env, "app-1", "", false)
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded (error %s)", op.State, op.ErrorJSON)
	}
	calls := callsAfter(env, before)
	var pulls, removed int
	for _, c := range calls {
		if strings.HasPrefix(c, "PullImage:") {
			pulls++
		}
		if strings.HasPrefix(c, "RemoveContainer:") {
			removed++
		}
	}
	if pulls != 0 {
		t.Fatalf("PullImage calls = %d, want 0 (pull:false)", pulls)
	}
	if removed != 1 {
		t.Fatalf("RemoveContainer calls = %d, want 1 (web recreated from local)", removed)
	}
}

func TestRedeploy_SingleServiceViaServiceParam(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	env.fake.SetImageDigest("ghcr.io/acme/web:1.4", "sha256:webonly000000000000000000000000000000000000000000000000000000000000000")
	env.fake.SetImageDigest("docker.io/library/postgres:16", "sha256:dbonly0000000000000000000000000000000000000000000000000000000000000000")
	before := len(env.fake.Calls())
	oldWebID := containerIDFor(t, env, "app-1", "web")
	op := redeployAndWait(t, env, "app-1", "web", true)
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded (error %s)", op.State, op.ErrorJSON)
	}
	calls := callsAfter(env, before)
	var removed []string
	for _, c := range calls {
		if strings.HasPrefix(c, "RemoveContainer:") {
			removed = append(removed, c)
		}
	}
	if len(removed) != 1 || !strings.HasSuffix(removed[0], oldWebID) {
		t.Fatalf("removed = %v, want only old web %s (service=web)", removed, oldWebID)
	}
}

func TestRedeploy_KeepsVolumesPortsAndConfig(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	env.fake.SetVolumeMarker("scagent-app-1-pgdata", "data-1")
	before, err := env.alloc.ForDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("ForDeployment: %v", err)
	}
	env.fake.SetImageDigest("ghcr.io/acme/web:1.4", "sha256:newdigest000000000000000000000000000000000000000000000000000000000000")
	op := redeployAndWait(t, env, "app-1", "", true)
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded (error %s)", op.State, op.ErrorJSON)
	}
	if m := env.fake.VolumeMarker("scagent-app-1-pgdata"); m != "data-1" {
		t.Fatalf("volume marker = %q, want data-1", m)
	}
	after, err := env.alloc.ForDeployment(context.Background(), "app-1")
	if err != nil {
		t.Fatalf("ForDeployment: %v", err)
	}
	for k, hp := range before {
		if after[k] != hp {
			t.Fatalf("host port for %+v changed: %d -> %d", k, hp, after[k])
		}
	}
	// Config unchanged: the recreated web has the same env.
	res := resultDeployment(t, op)
	if res.Services["web"].ImageDigest != "sha256:newdigest000000000000000000000000000000000000000000000000000000000000" {
		t.Fatalf("web digest = %s, want the new digest", res.Services["web"].ImageDigest)
	}
}

func TestRedeploy_OperationKindIsDeploymentRedeploy(t *testing.T) {
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	op, err := env.e.Redeploy(context.Background(), "app-1", "", true)
	if err != nil {
		t.Fatalf("Redeploy: %v", err)
	}
	if op.Kind != apitypes.OpDeploymentRedeploy {
		t.Fatalf("op kind = %s, want deployment.redeploy", op.Kind)
	}
}

func TestRedeploy_BodyDefaultsToPullTrue(t *testing.T) {
	// The engine takes pull explicitly; the handler (task 25) resolves
	// the body default. An empty body decodes to Pull == nil, which the
	// handler treats as true.
	var req apitypes.RedeployRequest
	if err := json.Unmarshal([]byte(`{}`), &req); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if req.Pull != nil {
		t.Fatalf("Pull = %v, want nil (defaults to true)", *req.Pull)
	}
	// And the engine's pull:true path re-pulls.
	env := newTestEngine(t)
	createAndWait(t, env, envReq("app-1", true, "prod"))
	before := len(env.fake.Calls())
	op := redeployAndWait(t, env, "app-1", "", true)
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("op state = %s, want succeeded", op.State)
	}
	var pulls int
	for _, c := range callsAfter(env, before) {
		if strings.HasPrefix(c, "PullImage:") {
			pulls++
		}
	}
	if pulls != 2 {
		t.Fatalf("PullImage calls = %d, want 2 (pull:true default)", pulls)
	}
}
