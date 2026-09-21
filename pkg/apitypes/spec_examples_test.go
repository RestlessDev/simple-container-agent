// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// specFixture reads one guide example from testdata/spec.
func specFixture(t *testing.T, name string) []byte {
	t.Helper()
	// #nosec G304 -- name is a fixed fixture filename from the test table.
	b, err := os.ReadFile(filepath.Join("testdata", "spec", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

// assertJSONEqual asserts that re-marshaling got produces the same JSON as
// the fixture (cmp over map[string]any), proving no field is dropped,
// renamed or added and that explicit nulls survive.
func assertJSONEqual(t *testing.T, fixture []byte, got any) {
	t.Helper()
	gotJSON, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("re-marshal: %v", err)
	}
	var wantMap, gotMap map[string]any
	if err := json.Unmarshal(fixture, &wantMap); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}
	if err := json.Unmarshal(gotJSON, &gotMap); err != nil {
		t.Fatalf("unmarshal re-marshal: %v", err)
	}
	if diff := cmp.Diff(wantMap, gotMap); diff != "" {
		t.Fatalf("JSON mismatch with fixture:\n%s", diff)
	}
}

func TestSpecExample_CreateRequest_DecodesAndValidates(t *testing.T) {
	fixture := specFixture(t, "create_request.json")
	var req DeploymentRequest
	if err := Decode(bytes.NewReader(fixture), &req); err != nil {
		t.Fatalf("strict decode: %v", err)
	}
	if err := req.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	assertJSONEqual(t, fixture, &req)
}

func TestSpecExample_Deployment_Decodes(t *testing.T) {
	fixture := specFixture(t, "deployment.json")
	var dep Deployment
	if err := json.Unmarshal(fixture, &dep); err != nil {
		t.Fatalf("lenient decode: %v", err)
	}
	assertJSONEqual(t, fixture, &dep)
}

func TestSpecExample_DryRun_Decodes(t *testing.T) {
	fixture := specFixture(t, "dry_run.json")
	var res DryRunResult
	if err := json.Unmarshal(fixture, &res); err != nil {
		t.Fatalf("lenient decode: %v", err)
	}
	assertJSONEqual(t, fixture, &res)
}

func TestSpecExample_PolicyViolation_Decodes(t *testing.T) {
	fixture := specFixture(t, "policy_violation.json")
	var body ErrorBody
	if err := json.Unmarshal(fixture, &body); err != nil {
		t.Fatalf("lenient decode: %v", err)
	}
	assertJSONEqual(t, fixture, &body)
}

func TestSpecExample_Operation_Decodes(t *testing.T) {
	fixture := specFixture(t, "operation.json")
	var op Operation
	if err := json.Unmarshal(fixture, &op); err != nil {
		t.Fatalf("lenient decode: %v", err)
	}
	assertJSONEqual(t, fixture, &op)
}

func TestSpecExample_InsufficientCapacityError_Decodes(t *testing.T) {
	fixture := specFixture(t, "error_insufficient_capacity.json")
	var body ErrorBody
	if err := json.Unmarshal(fixture, &body); err != nil {
		t.Fatalf("lenient decode: %v", err)
	}
	assertJSONEqual(t, fixture, &body)
}

func TestSpecExample_AgentInfo_Decodes(t *testing.T) {
	fixture := specFixture(t, "agent_info.json")
	var info AgentInfo
	if err := json.Unmarshal(fixture, &info); err != nil {
		t.Fatalf("lenient decode: %v", err)
	}
	assertJSONEqual(t, fixture, &info)
}

func TestSpecExample_Health_Decodes(t *testing.T) {
	fixture := specFixture(t, "health.json")
	var h Health
	if err := json.Unmarshal(fixture, &h); err != nil {
		t.Fatalf("lenient decode: %v", err)
	}
	assertJSONEqual(t, fixture, &h)
}

func TestSpecExample_Capacity_Decodes(t *testing.T) {
	fixture := specFixture(t, "capacity.json")
	var c Capacity
	if err := json.Unmarshal(fixture, &c); err != nil {
		t.Fatalf("lenient decode: %v", err)
	}
	assertJSONEqual(t, fixture, &c)
}

func TestSpecExample_WireGuard_Decodes(t *testing.T) {
	fixture := specFixture(t, "wireguard.json")
	var wg WireGuardStatus
	if err := json.Unmarshal(fixture, &wg); err != nil {
		t.Fatalf("lenient decode: %v", err)
	}
	assertJSONEqual(t, fixture, &wg)
}

func TestSpecExample_Event_Decodes(t *testing.T) {
	fixture := specFixture(t, "event.json")
	var ev Event
	if err := json.Unmarshal(fixture, &ev); err != nil {
		t.Fatalf("lenient decode: %v", err)
	}
	assertJSONEqual(t, fixture, &ev)
}

func TestSpecExample_WebhookBatch_Decodes(t *testing.T) {
	fixture := specFixture(t, "webhook_batch.json")
	var batch EventBatch
	if err := json.Unmarshal(fixture, &batch); err != nil {
		t.Fatalf("lenient decode: %v", err)
	}
	assertJSONEqual(t, fixture, &batch)
}

func TestSpecExample_RegisterRequest_Decodes(t *testing.T) {
	fixture := specFixture(t, "register_request.json")
	var req RegisterRequest
	if err := Decode(bytes.NewReader(fixture), &req); err != nil {
		t.Fatalf("strict decode: %v", err)
	}
	assertJSONEqual(t, fixture, &req)
}

func TestSpecExample_RegisterResponse_Decodes(t *testing.T) {
	fixture := specFixture(t, "register_response.json")
	var resp RegisterResponse
	if err := json.Unmarshal(fixture, &resp); err != nil {
		t.Fatalf("lenient decode: %v", err)
	}
	assertJSONEqual(t, fixture, &resp)
}

func TestSpecExample_Heartbeat_Decodes(t *testing.T) {
	fixture := specFixture(t, "heartbeat.json")
	var hb Heartbeat
	if err := json.Unmarshal(fixture, &hb); err != nil {
		t.Fatalf("lenient decode: %v", err)
	}
	assertJSONEqual(t, fixture, &hb)
}

func TestSpecExample_FleetConfig_Decodes(t *testing.T) {
	fixture := specFixture(t, "fleet_config.json")
	bundle, err := ParseSignedBundle(fixture)
	if err != nil {
		t.Fatalf("parse signed bundle: %v", err)
	}
	assertJSONEqual(t, fixture, &bundle)
}

func TestSpecExample_BackupTargets_Decodes(t *testing.T) {
	fixture := specFixture(t, "backup_targets.json")
	var req BackupTargetsRequest
	if err := Decode(bytes.NewReader(fixture), &req); err != nil {
		t.Fatalf("strict decode: %v", err)
	}
	assertJSONEqual(t, fixture, &req)
}

func TestSpecExample_Manifest_Decodes(t *testing.T) {
	fixture := specFixture(t, "manifest.json")
	var m Manifest
	if err := json.Unmarshal(fixture, &m); err != nil {
		t.Fatalf("lenient decode: %v", err)
	}
	assertJSONEqual(t, fixture, &m)
}

func TestSpecExample_BackupRequestAndResult_Decode(t *testing.T) {
	reqFixture := specFixture(t, "backup_request.json")
	var req BackupRequest
	if err := Decode(bytes.NewReader(reqFixture), &req); err != nil {
		t.Fatalf("strict decode request: %v", err)
	}
	assertJSONEqual(t, reqFixture, &req)

	resFixture := specFixture(t, "backup_result.json")
	var res BackupResult
	if err := json.Unmarshal(resFixture, &res); err != nil {
		t.Fatalf("lenient decode result: %v", err)
	}
	assertJSONEqual(t, resFixture, &res)
}

func TestSpecExample_RestoreRequest_DecodesAndValidates(t *testing.T) {
	fixture := specFixture(t, "restore_request.json")
	var req DeploymentRequest
	if err := Decode(bytes.NewReader(fixture), &req); err != nil {
		t.Fatalf("strict decode: %v", err)
	}
	if err := req.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	assertJSONEqual(t, fixture, &req)
}

func TestSpecExample_MinimalRequest_DecodesAndValidates(t *testing.T) {
	fixture := specFixture(t, "minimal_request.json")
	var req DeploymentRequest
	if err := Decode(bytes.NewReader(fixture), &req); err != nil {
		t.Fatalf("strict decode: %v", err)
	}
	if err := req.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	assertJSONEqual(t, fixture, &req)
}

func TestSpecExample_PostDeploy_Decodes(t *testing.T) {
	fixture := specFixture(t, "post_deploy.json")
	var steps []PostDeployStep
	if err := Decode(bytes.NewReader(fixture), &steps); err != nil {
		t.Fatalf("strict decode: %v", err)
	}
	gotJSON, err := json.Marshal(steps)
	if err != nil {
		t.Fatalf("re-marshal: %v", err)
	}
	var wantArr, gotArr []any
	if err := json.Unmarshal(fixture, &wantArr); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}
	if err := json.Unmarshal(gotJSON, &gotArr); err != nil {
		t.Fatalf("unmarshal re-marshal: %v", err)
	}
	if diff := cmp.Diff(wantArr, gotArr); diff != "" {
		t.Fatalf("JSON mismatch with fixture:\n%s", diff)
	}
}

func TestSpecExample_ExecRequest_Decodes(t *testing.T) {
	fixture := specFixture(t, "exec_request.json")
	var req ExecRequest
	if err := Decode(bytes.NewReader(fixture), &req); err != nil {
		t.Fatalf("strict decode: %v", err)
	}
	assertJSONEqual(t, fixture, &req)
}

func TestSpecExample_WebhooksRequest_Decodes(t *testing.T) {
	fixture := specFixture(t, "webhooks_request.json")
	var req WebhooksRequest
	if err := Decode(bytes.NewReader(fixture), &req); err != nil {
		t.Fatalf("strict decode: %v", err)
	}
	assertJSONEqual(t, fixture, &req)
}

func TestSpecExample_UpgradeRequest_Decodes(t *testing.T) {
	fixture := specFixture(t, "upgrade_request.json")
	var req UpgradeRequest
	if err := Decode(bytes.NewReader(fixture), &req); err != nil {
		t.Fatalf("strict decode: %v", err)
	}
	assertJSONEqual(t, fixture, &req)
}

func TestSpecExample_RotateKeyResponse_Decodes(t *testing.T) {
	fixture := specFixture(t, "rotate_key_response.json")
	var resp RotateKeyResponse
	if err := json.Unmarshal(fixture, &resp); err != nil {
		t.Fatalf("lenient decode: %v", err)
	}
	assertJSONEqual(t, fixture, &resp)
}
