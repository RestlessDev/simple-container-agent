// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
	"github.com/google/go-cmp/cmp"
)

// rawComparer compares json.RawMessage values semantically: whitespace
// inside a RawMessage is insignificant, so MarshalIndent round-trips change
// it without changing the value.
var rawComparer = cmp.Comparer(func(a, b json.RawMessage) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	var av, bv any
	if err := json.Unmarshal(a, &av); err != nil {
		return false
	}
	if err := json.Unmarshal(b, &bv); err != nil {
		return false
	}
	return cmp.Equal(av, bv)
})

// goldenRoundTrip marshals v with MarshalIndent (2-space, trailing
// newline), compares against testdata/<name>.golden via testutil.Golden,
// then unmarshals the golden back and cmp.Diffs it with the original.
func goldenRoundTrip(t *testing.T, name string, v any) {
	t.Helper()
	got, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got = append(got, '\n')
	testutil.Golden(t, name, got)
	back := reflect.New(reflect.TypeOf(v).Elem()).Interface()
	if err := json.Unmarshal(got, back); err != nil {
		t.Fatalf("unmarshal golden: %v", err)
	}
	if diff := cmp.Diff(v, back, rawComparer); diff != "" {
		t.Fatalf("round-trip mismatch:\n%s", diff)
	}
}

func decodeFixture[T any](t *testing.T, name string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(specFixture(t, name), &v); err != nil {
		t.Fatalf("decode %s: %v", name, err)
	}
	return v
}

func TestGolden_DeploymentRequest(t *testing.T) {
	v := decodeFixture[DeploymentRequest](t, "create_request.json")
	goldenRoundTrip(t, "DeploymentRequest", &v)
}

func TestGolden_Deployment(t *testing.T) {
	v := decodeFixture[Deployment](t, "deployment.json")
	goldenRoundTrip(t, "Deployment", &v)
}

func TestGolden_DryRunResult(t *testing.T) {
	v := decodeFixture[DryRunResult](t, "dry_run.json")
	goldenRoundTrip(t, "DryRunResult", &v)
}

func TestGolden_ErrorBody(t *testing.T) {
	v := decodeFixture[ErrorBody](t, "error_insufficient_capacity.json")
	goldenRoundTrip(t, "ErrorBody", &v)
}

func TestGolden_Operation(t *testing.T) {
	v := decodeFixture[Operation](t, "operation.json")
	goldenRoundTrip(t, "Operation", &v)
}

func TestGolden_AgentInfo(t *testing.T) {
	v := decodeFixture[AgentInfo](t, "agent_info.json")
	goldenRoundTrip(t, "AgentInfo", &v)
}

func TestGolden_Health(t *testing.T) {
	v := decodeFixture[Health](t, "health.json")
	goldenRoundTrip(t, "Health", &v)
}

func TestGolden_Capacity(t *testing.T) {
	v := decodeFixture[Capacity](t, "capacity.json")
	goldenRoundTrip(t, "Capacity", &v)
}

func TestGolden_WireGuardStatus(t *testing.T) {
	v := decodeFixture[WireGuardStatus](t, "wireguard.json")
	goldenRoundTrip(t, "WireGuardStatus", &v)
}

func TestGolden_Event(t *testing.T) {
	v := decodeFixture[Event](t, "event.json")
	goldenRoundTrip(t, "Event", &v)
}

func TestGolden_EventBatch(t *testing.T) {
	v := decodeFixture[EventBatch](t, "webhook_batch.json")
	goldenRoundTrip(t, "EventBatch", &v)
}

func TestGolden_RegisterRequest(t *testing.T) {
	v := decodeFixture[RegisterRequest](t, "register_request.json")
	goldenRoundTrip(t, "RegisterRequest", &v)
}

func TestGolden_RegisterResponse(t *testing.T) {
	v := decodeFixture[RegisterResponse](t, "register_response.json")
	goldenRoundTrip(t, "RegisterResponse", &v)
}

func TestGolden_Heartbeat(t *testing.T) {
	v := decodeFixture[Heartbeat](t, "heartbeat.json")
	goldenRoundTrip(t, "Heartbeat", &v)
}

func TestGolden_SignedBundle(t *testing.T) {
	fixture := specFixture(t, "fleet_config.json")
	bundle, err := ParseSignedBundle(fixture)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got, err := json.MarshalIndent(&bundle, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got = append(got, '\n')
	testutil.Golden(t, "SignedBundle", got)
	var back SignedBundle
	if err := json.Unmarshal(got, &back); err != nil {
		t.Fatalf("unmarshal golden: %v", err)
	}
	back.Raw = append(json.RawMessage(nil), got...)
	if diff := cmp.Diff(&bundle, &back); diff != "" {
		t.Fatalf("round-trip mismatch:\n%s", diff)
	}
}

func TestGolden_BackupTargetsRequest(t *testing.T) {
	v := decodeFixture[BackupTargetsRequest](t, "backup_targets.json")
	goldenRoundTrip(t, "BackupTargetsRequest", &v)
}

func TestGolden_Manifest(t *testing.T) {
	v := decodeFixture[Manifest](t, "manifest.json")
	goldenRoundTrip(t, "Manifest", &v)
}

func TestGolden_BackupRequest(t *testing.T) {
	v := decodeFixture[BackupRequest](t, "backup_request.json")
	goldenRoundTrip(t, "BackupRequest", &v)
}

func TestGolden_BackupResult(t *testing.T) {
	v := decodeFixture[BackupResult](t, "backup_result.json")
	goldenRoundTrip(t, "BackupResult", &v)
}

func TestGolden_ExecRequest(t *testing.T) {
	v := decodeFixture[ExecRequest](t, "exec_request.json")
	goldenRoundTrip(t, "ExecRequest", &v)
}

func TestGolden_RotateKeyResponse(t *testing.T) {
	v := decodeFixture[RotateKeyResponse](t, "rotate_key_response.json")
	goldenRoundTrip(t, "RotateKeyResponse", &v)
}

func TestGolden_UpgradeRequest(t *testing.T) {
	v := decodeFixture[UpgradeRequest](t, "upgrade_request.json")
	goldenRoundTrip(t, "UpgradeRequest", &v)
}

func TestGolden_WebhooksRequest(t *testing.T) {
	v := decodeFixture[WebhooksRequest](t, "webhooks_request.json")
	goldenRoundTrip(t, "WebhooksRequest", &v)
}

func TestGolden_SetupCode(t *testing.T) {
	// #nosec G101 -- fake setup-code values for a golden test.
	v := SetupCode{
		URL:        "https://cp.example.com",
		Token:      "iZfsmj2h5EeSuTb5uv_WdCYpANWvi_3qsjUS0Rdm3gk",
		Pin:        "sha256:01ce8340469c784d6b3aa0a2e59647f213805173b4c31a2f7757655435b66320",
		Labels:     map[string]string{"pool": "default"},
		MinVersion: "0.1.0",
	}
	goldenRoundTrip(t, "SetupCode", &v)
}

func TestGolden_SealedValue(t *testing.T) {
	v := SealedValue{V: 1, Enc: "4PLnwwGv3ty2J0Mm4N0jow5thH9LzDvfA0nM5ucekB4", CT: "VSf3NWqHzsXQYXZzMrr23VKo2YrUaXBL4n5utAOrkudVJ_c1aofOxdBhdnMyuvbdUqjZitRpcEvifm60A6uS5w"}
	goldenRoundTrip(t, "SealedValue", &v)
}

func TestGolden_EnvSecret(t *testing.T) {
	v := EnvSecret{Sealed: SealedValue{V: 1, Enc: "4PLnwwGv3ty2J0Mm4N0jow5thH9LzDvfA0nM5ucekB4", CT: "VSf3NWqHzsXQYXZzMrr23VKo2YrUaXBL4n5utAOrkudVJ_c1aofOxdBhdnMyuvbdUqjZitRpcEvifm60A6uS5w"}}
	goldenRoundTrip(t, "EnvSecret", &v)
}

func TestGolden_DeploymentSummary(t *testing.T) {
	v := DeploymentSummary{
		DeploymentID: "app-7f3a9c",
		State:        StateRunning,
		Revision:     1,
		Services:     map[string]string{"web": "running", "db": "running"},
		Ports: []PortMapping{
			{Service: "web", ContainerPort: 8080, Protocol: "tcp", Kind: "http", HostIP: "10.77.0.7", HostPort: 20417, Hostnames: []string{"blog.customer.com"}, Groups: []string{"default"}},
		},
		Hostnames: []string{"blog.customer.com"},
		Labels:    map[string]string{"tenant": "acme"},
		UpdatedAt: mustParseTime(t, "2026-09-20T15:04:31Z"),
	}
	goldenRoundTrip(t, "DeploymentSummary", &v)
}

func TestGolden_List(t *testing.T) {
	next := "op_9f2c41d07a3b5e8c1d2f3a4b"
	v := List[HostnameRow]{
		Items: []HostnameRow{
			{Hostname: "blog.customer.com", DeploymentID: "app-7f3a9c", Service: "web", ContainerPort: 8080, Protocol: "tcp", HostIP: "10.77.0.7", HostPort: 20417},
		},
		Next: &next,
	}
	goldenRoundTrip(t, "List", &v)
}

func TestGolden_LogLine(t *testing.T) {
	v := LogLine{TS: mustParseTime(t, "2026-09-20T15:04:22.118Z"), Service: "web", Stream: "stdout", Line: "GET /healthz 200"}
	goldenRoundTrip(t, "LogLine", &v)
}

func TestGolden_HostSample(t *testing.T) {
	v := HostSample{
		Time: mustParseTime(t, "2026-09-20T15:04:05Z"),
		CPU: HostCPU{
			Percent: 23.5, PerCore: []float64{30.1, 20.0, 22.2, 21.7},
			Load1: 0.8, Load5: 0.7, Load15: 0.6,
		},
		Memory: HostMemory{TotalBytes: 8589934592, UsedBytes: 3221225472, AvailableBytes: 5368709120, SwapUsedBytes: 0},
		Disks: []HostDisk{
			{Mount: "/var/lib/containers", TotalBytes: 107374182400, UsedBytes: 26843545600, InodesUsed: 210000, InodesTotal: 52428800},
		},
		Network:    HostNetwork{RXBytes: 123456789, TXBytes: 98765432, RXBps: 12000.0, TXBps: 8000.0},
		Tunnel:     HostTunnel{RXBytes: 1048576, TXBytes: 2097152},
		Allocated:  HostAllocated{MemoryBytes: 4294967296, CPUMillicores: 3000, DiskBytes: 26843545600, Ports: 200},
		Containers: HostContainers{Running: 14, Stopped: 5, Unhealthy: 0},
	}
	goldenRoundTrip(t, "HostSample", &v)
}

func TestGolden_DeploymentSample(t *testing.T) {
	v := DeploymentSample{
		DeploymentID: "app-7f3a9c",
		Time:         mustParseTime(t, "2026-09-20T15:04:05Z"),
		Services: map[string]ServiceSample{
			"web": {State: "running", CPUPercent: 12.5, MemoryBytes: 268435456, MemoryLimitBytes: 1073741824,
				NetRXBytes: 1048576, NetTXBytes: 2097152, BlockReadBytes: 0, BlockWriteBytes: 4096,
				Pids: 23, Restarts: 0, OOMKilled: false, Health: "healthy"},
		},
		Disk: DeploymentSampleDisk{UsedBytes: 734003200, QuotaBytes: 10737418240},
	}
	goldenRoundTrip(t, "DeploymentSample", &v)
}

func TestGolden_ComposeValidateRequest(t *testing.T) {
	v := ComposeValidateRequest{Compose: "services:\n  web:\n    image: nginx\n", Env: map[string]string{"APP_ENV": "production"}}
	goldenRoundTrip(t, "ComposeValidateRequest", &v)
}

func TestGolden_HostnamesRequest(t *testing.T) {
	v := HostnamesRequest{
		Hostnames: []string{"blog.customer.com"},
		Services: map[string]HostnamesServiceOverlay{
			"web": {Ports: []PortHostnames{{ContainerPort: 8080, Protocol: "tcp", Hostnames: []string{"blog.customer.com"}}}},
		},
	}
	goldenRoundTrip(t, "HostnamesRequest", &v)
}

func TestGolden_RedeployRequest(t *testing.T) {
	pull := true
	v := RedeployRequest{Pull: &pull}
	goldenRoundTrip(t, "RedeployRequest", &v)
}

func TestGolden_StopRequest(t *testing.T) {
	timeout := 30
	v := StopRequest{TimeoutS: &timeout}
	goldenRoundTrip(t, "StopRequest", &v)
}

func TestGolden_PostDeployStep(t *testing.T) {
	timeout := 120
	v := PostDeployStep{Service: "web", Script: "#!/bin/sh\nset -e\n./migrate.sh\n", TimeoutS: &timeout, OnFailure: "fail_deployment", Run: "once"}
	goldenRoundTrip(t, "PostDeployStep", &v)
}

func TestGolden_DeleteResult(t *testing.T) {
	v := DeleteResult{
		FreedBytes: 1073741824,
		Removed:    DeleteRemoved{Containers: 2, Networks: 1, Volumes: 1, Secrets: 0, Images: 3},
		Kept:       &DeleteKept{Volumes: []string{"pgdata"}},
	}
	goldenRoundTrip(t, "DeleteResult", &v)
}

func TestGolden_ExecResult(t *testing.T) {
	v := ExecResult{ExitCode: 0, Stdout: "hi\n", Stderr: "", Truncated: false, TimedOut: false}
	goldenRoundTrip(t, "ExecResult", &v)
}

func TestGolden_ConfigApplied(t *testing.T) {
	v := ConfigApplied{AppliedGeneration: 42, Changed: true}
	goldenRoundTrip(t, "ConfigApplied", &v)
}

func TestGolden_DecommissionRequest(t *testing.T) {
	v := DecommissionRequest{Confirm: "decommission"}
	goldenRoundTrip(t, "DecommissionRequest", &v)
}

func TestGolden_VerifyBackupRequest(t *testing.T) {
	v := VerifyBackupRequest{
		Target:    "b2-main",
		BackupID:  "2026-09-20T03-00-00Z",
		SealedKey: SealedValue{V: 1, Enc: "qmPtT84E1BGcivvjET14qKdGR-MiQtwRUxQKandZasw", CT: "hMbaCgK_9XkqjJpTn50YO7RloJC6yvhuxFBECPckVwGExtoKAr_1eSqMmlOfnRg7tGWgkLrK-G7EUEQI9yRXAQ"},
	}
	goldenRoundTrip(t, "VerifyBackupRequest", &v)
}

func TestGolden_VerifyBackupResult(t *testing.T) {
	v := VerifyBackupResult{OK: true, Parts: 4, Bytes: 79691776}
	goldenRoundTrip(t, "VerifyBackupResult", &v)
}

func TestGolden_BackupInfo(t *testing.T) {
	v := BackupInfo{
		DeploymentID: "app-7f3a9c",
		BackupID:     "2026-09-20T03-00-00Z",
		CreatedAt:    mustParseTime(t, "2026-09-20T03:00:12Z"),
		Bytes:        734003200,
		Target:       "b2-main",
	}
	goldenRoundTrip(t, "BackupInfo", &v)
}

func TestGolden_RestoreFrom(t *testing.T) {
	v := RestoreFrom{
		Target:             "b2-main",
		BackupID:           "2026-09-20T03-00-00Z",
		SourceDeploymentID: "app-7f3a9c",
		SealedKey:          SealedValue{V: 1, Enc: "qmPtT84E1BGcivvjET14qKdGR-MiQtwRUxQKandZasw", CT: "hMbaCgK_9XkqjJpTn50YO7RloJC6yvhuxFBECPckVwGExtoKAr_1eSqMmlOfnRg7tGWgkLrK-G7EUEQI9yRXAQ"},
	}
	goldenRoundTrip(t, "RestoreFrom", &v)
}

func TestGolden_RestoreOverrides(t *testing.T) {
	mem := int64(2147483648)
	v := RestoreOverrides{
		Hostnames: []string{"blog.customer.com"},
		Resources: &Resources{MemoryBytes: &mem},
		Env:       map[string]string{"APP_ENV": "production"},
	}
	goldenRoundTrip(t, "RestoreOverrides", &v)
}

func TestGolden_BackupSettings(t *testing.T) {
	v := BackupSettings{Target: "b2-main", Schedule: "0 3 * * *", Retain: 7, Consistency: "stop"}
	goldenRoundTrip(t, "BackupSettings", &v)
}

func TestGolden_RegistryAuth(t *testing.T) {
	v := RegistryAuth{Server: "ghcr.io", Sealed: SealedValue{V: 1, Enc: "6rcxcxx_puY4MSTYFBHJ1LhBKrmF1dD4oEm7TyU5d3Q", CT: "A8d_cK32D7JiXq6gJFVI3Lvkn-IDU5KWgVpezO0g4_0Dx39wrfYPsmJerqAkVUjcu-Sf4gNTkpaBWl7M7SDj_Q"}}
	goldenRoundTrip(t, "RegistryAuth", &v)
}

func TestGolden_Resources(t *testing.T) {
	mem, cpu, disk := int64(2147483648), int64(1500), int64(10737418240)
	v := Resources{MemoryBytes: &mem, CPUMillicores: &cpu, DiskQuotaBytes: &disk}
	goldenRoundTrip(t, "Resources", &v)
}

func TestGolden_ServiceResources(t *testing.T) {
	mem, cpu, layer := int64(1073741824), int64(1000), int64(1073741824)
	v := ServiceResources{MemoryBytes: &mem, CPUMillicores: &cpu, LayerQuotaBytes: &layer}
	goldenRoundTrip(t, "ServiceResources", &v)
}

func TestGolden_ServiceOverlay(t *testing.T) {
	mem := int64(1073741824)
	groups := []string{"default"}
	v := ServiceOverlay{
		Resources: &ServiceResources{MemoryBytes: &mem},
		Ports: []PortSpec{
			{ContainerPort: 8080, Protocol: "tcp", Kind: "http", Hostnames: []string{"blog.customer.com"}, Groups: &groups},
		},
	}
	goldenRoundTrip(t, "ServiceOverlay", &v)
}

func TestGolden_PortSpec(t *testing.T) {
	groups := []string{"default"}
	v := PortSpec{ContainerPort: 8080, Protocol: "tcp", Kind: "http", Hostnames: []string{"blog.customer.com"}, Groups: &groups}
	goldenRoundTrip(t, "PortSpec", &v)
}

func TestGolden_VolumeOverlay(t *testing.T) {
	q := int64(8589934592)
	v := VolumeOverlay{QuotaBytes: &q}
	goldenRoundTrip(t, "VolumeOverlay", &v)
}

func TestGolden_NetworkSettings(t *testing.T) {
	v := NetworkSettings{Egress: "internet"}
	goldenRoundTrip(t, "NetworkSettings", &v)
}

func TestGolden_HeartbeatResponse(t *testing.T) {
	gen := int64(43)
	v := HeartbeatResponse{LatestGeneration: &gen}
	goldenRoundTrip(t, "HeartbeatResponse", &v)
}

func TestGolden_CPInfo(t *testing.T) {
	v := CPInfo{
		Keys: []CPKey{
			{ID: "k2", Ed25519: "096kPOINxudttfXjzmEe1LDH1QRtF3bx8iI31QPBU68=", Role: "admin"},
		},
		TLSClientSPKI: []string{"sha256:37b490bdfad4e92b9db69cfb84aca2bfb1926073feb8775e27990cb07fea07c3"},
	}
	goldenRoundTrip(t, "CPInfo", &v)
}

func TestGolden_RegisterTunnel(t *testing.T) {
	v := RegisterTunnel{IP: "10.77.0.7", OverlayCIDR: "10.77.0.0/16", Mode: "wireguard"}
	goldenRoundTrip(t, "RegisterTunnel", &v)
}

func TestGolden_CPKey(t *testing.T) {
	v := CPKey{ID: "k2", Ed25519: "096kPOINxudttfXjzmEe1LDH1QRtF3bx8iI31QPBU68=", Role: "admin"}
	goldenRoundTrip(t, "CPKey", &v)
}

func TestGolden_Overlay(t *testing.T) {
	v := Overlay{CIDR: "10.77.0.0/16", ListenPort: 51820}
	goldenRoundTrip(t, "Overlay", &v)
}

func TestGolden_ProxyEntry(t *testing.T) {
	v := ProxyEntry{Name: "core-1", WGPublicKey: "R7/pFlvCySvXujLmjjEa7PweHX61GjSclij11C8eyHI=", TunnelIP: "10.77.1.5", API: true}
	goldenRoundTrip(t, "ProxyEntry", &v)
}

func TestGolden_APISource(t *testing.T) {
	v := APISource{CIDR: "198.51.100.0/24"}
	goldenRoundTrip(t, "APISource", &v)
}

func TestGolden_FleetConfig(t *testing.T) {
	v := decodeFixture[FleetConfig](t, "fleet_config.json")
	goldenRoundTrip(t, "FleetConfig", &v)
}

func TestGolden_DeploymentPatch(t *testing.T) {
	v := DeploymentPatch{
		Resources: rawPtr(`{"memory_bytes":2147483648}`),
		Services:  rawPtr(`{"web":{"resources":{"memory_bytes":1073741824}}}`),
		Hostnames: rawPtr(`["blog.customer.com"]`),
		Labels:    rawPtr(`{"tenant":"acme"}`),
		Backup:    rawPtr(`null`),
		Volumes:   rawPtr(`{"pgdata":{"quota_bytes":8589934592}}`),
		Env:       rawPtr(`{"APP_ENV":"production"}`),
	}
	goldenRoundTrip(t, "DeploymentPatch", &v)
}

func TestGolden_DeleteRemoved(t *testing.T) {
	v := DeleteRemoved{Containers: 2, Networks: 1, Volumes: 1, Secrets: 0, Images: 3}
	goldenRoundTrip(t, "DeleteRemoved", &v)
}

func TestGolden_DeleteKept(t *testing.T) {
	v := DeleteKept{Volumes: []string{"pgdata"}}
	goldenRoundTrip(t, "DeleteKept", &v)
}

func TestGolden_OpStep(t *testing.T) {
	started := mustParseTime(t, "2026-09-20T15:04:05Z")
	finished := mustParseTime(t, "2026-09-20T15:04:06Z")
	v := OpStep{Name: "validate", State: "succeeded", StartedAt: &started, FinishedAt: &finished}
	goldenRoundTrip(t, "OpStep", &v)
}

func TestGolden_ErrorDetail(t *testing.T) {
	v := ErrorDetail{
		Code:    "insufficient_capacity",
		Message: "Not enough memory to start this deployment",
		Details: map[string]any{"resource": "memory", "required": float64(2147483648), "available": float64(1073741824)},
	}
	goldenRoundTrip(t, "ErrorDetail", &v)
}

func TestGolden_PublicKeys(t *testing.T) {
	v := PublicKeys{
		Sign:    "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=",
		Enc:     "AclmB//JPxf0x0FMvs9WKouxgBwKYIBn+6qEmfh3bS0=",
		WG:      "3nGz0fZq0kP1Y0m0bC6gQ0y4e2s0mQ0h0V0m0m0m0m0=",
		TLSSPKI: "sha256:01ce8340469c784d6b3aa0a2e59647f213805173b4c31a2f7757655435b66320",
	}
	goldenRoundTrip(t, "PublicKeys", &v)
}

func TestGolden_TunnelInfo(t *testing.T) {
	v := TunnelInfo{Mode: "wireguard", IP: "10.77.0.7"}
	goldenRoundTrip(t, "TunnelInfo", &v)
}

func TestGolden_HostFacts(t *testing.T) {
	v := HostFacts{
		Hostname: "agent-nyc3-01", PublicIPs: []string{"203.0.113.20"}, PrivateIPs: []string{"10.132.0.4"},
		CPUCount: 4, MemoryBytes: 8589934592, DiskBytes: 107374182400,
		OS: "ubuntu 24.04", Kernel: "6.8.0-45-generic", Arch: "amd64",
		PodmanVersion: "5.0.3", Provider: "digitalocean",
		Capabilities: map[string]bool{"disk_quota": true, "wireguard": true, "cgroup_v2": true, "backup": true},
	}
	goldenRoundTrip(t, "HostFacts", &v)
}

func TestGolden_HealthCheck(t *testing.T) {
	gen := int64(42)
	skew := int64(-12)
	v := HealthCheck{OK: true, Version: "5.0.3", AppliedGeneration: &gen, SkewMS: &skew}
	goldenRoundTrip(t, "HealthCheck", &v)
}

func TestGolden_WGPeerStatus(t *testing.T) {
	hs := mustParseTime(t, "2026-09-20T15:03:58Z")
	v := WGPeerStatus{
		Name: "core-1", PublicKey: "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZjAxMjM0NTY=", TunnelIP: "10.77.1.5",
		API: true, Endpoint: "198.51.100.10:51820", LastHandshake: &hs,
		RxBytes: 1048576, TxBytes: 2097152,
	}
	goldenRoundTrip(t, "WGPeerStatus", &v)
}

func TestGolden_HeartbeatDeployments(t *testing.T) {
	v := HeartbeatDeployments{Total: 12, Running: 9}
	goldenRoundTrip(t, "HeartbeatDeployments", &v)
}

func TestGolden_HeartbeatCapacity(t *testing.T) {
	v := HeartbeatCapacity{MemoryFreeBytes: 3221225472, CPUFreeMillicores: 1500, DiskFreeBytes: 53687091200, PortsFree: 19800}
	goldenRoundTrip(t, "HeartbeatCapacity", &v)
}

func TestGolden_HeartbeatTunnel(t *testing.T) {
	hs := mustParseTime(t, "2026-09-20T15:03:58Z")
	v := HeartbeatTunnel{LastHandshake: &hs}
	goldenRoundTrip(t, "HeartbeatTunnel", &v)
}

func TestGolden_ManifestRecipient(t *testing.T) {
	v := ManifestRecipient{KID: "app-1", Enc: "HOYG_93ZnnTqAD7Ogw-O4zsqZFbrTQJXtjQywjIeQPU", CT: "cC3ZM5LjDKiLFsnVw-jJRpKzQo7lCBBlJ9ri5N0I3hdwLdkzkuMMqIsWydXD6MlG"}
	goldenRoundTrip(t, "ManifestRecipient", &v)
}

func TestGolden_ManifestPart(t *testing.T) {
	v := ManifestPart{Name: "spec.json.enc", Size: 4112, SHA256: "59e0a3cc7a0c45f96735bf1f06325db90b4bb742f257df12b6b18df3d2126499"}
	goldenRoundTrip(t, "ManifestPart", &v)
}

func TestGolden_ManifestVolume(t *testing.T) {
	v := ManifestVolume{Name: "pgdata", Parts: []string{"volumes/pgdata.tar.zst.enc.000", "volumes/pgdata.tar.zst.enc.001"}}
	goldenRoundTrip(t, "ManifestVolume", &v)
}

func TestGolden_DryRunBudget(t *testing.T) {
	v := DryRunBudget{MemoryBytes: 2147483648, CPUMillicores: 1500, DiskBytes: 10737418240}
	goldenRoundTrip(t, "DryRunBudget", &v)
}

func TestGolden_DryRunCapacity(t *testing.T) {
	v := DryRunCapacity{Fits: true}
	goldenRoundTrip(t, "DryRunCapacity", &v)
}

func TestGolden_Violation(t *testing.T) {
	v := Violation{Rule: "privileged", Service: "web", Path: "services.web.privileged", Message: "privileged containers are not allowed"}
	goldenRoundTrip(t, "Violation", &v)
}

func TestGolden_ServiceStatus(t *testing.T) {
	started := mustParseTime(t, "2026-09-20T15:04:20Z")
	v := ServiceStatus{
		State: "running", ContainerID: "d0f631ca1ddba8db3bcfcb9e057cdc98d0379f1bee00e75a545147a27dadd982",
		Image: "ghcr.io/acme/web:1.4", ImageDigest: "sha256:a43c9bd24f792152f6ffdb375910e128c823cffed4a3762337fb6920d442f404",
		Health: "healthy", RestartCount: 0, ExitCode: nil, OOMKilled: false, StartedAt: &started,
	}
	goldenRoundTrip(t, "ServiceStatus", &v)
}

func TestGolden_PortMapping(t *testing.T) {
	v := PortMapping{
		Service: "web", ContainerPort: 8080, Protocol: "tcp", Kind: "http",
		HostIP: "10.77.0.7", HostPort: 20417,
		Hostnames: []string{"blog.customer.com"}, Groups: []string{"default"},
	}
	goldenRoundTrip(t, "PortMapping", &v)
}

func TestGolden_DiskUsage(t *testing.T) {
	v := DiskUsage{UsedBytes: 734003200, QuotaBytes: 10737418240}
	goldenRoundTrip(t, "DiskUsage", &v)
}

func TestGolden_PostDeployResult(t *testing.T) {
	code := 0
	v := PostDeployResult{Service: "web", Status: "succeeded", ExitCode: &code}
	goldenRoundTrip(t, "PostDeployResult", &v)
}

func TestGolden_BackupStatus(t *testing.T) {
	last := mustParseTime(t, "2026-09-20T03:00:12Z")
	v := BackupStatus{Target: "b2-main", Schedule: "0 3 * * *", LastBackupAt: &last}
	goldenRoundTrip(t, "BackupStatus", &v)
}

func TestGolden_CapacityTotal(t *testing.T) {
	v := CapacityTotal{MemoryBytes: 8589934592, CPUMillicores: 4000, DiskBytes: 107374182400, Ports: 20000}
	goldenRoundTrip(t, "CapacityTotal", &v)
}

func TestGolden_CapacityReserved(t *testing.T) {
	v := CapacityReserved{MemoryBytes: 536870912, CPUMillicores: 1000, DiskBytes: 10737418240}
	goldenRoundTrip(t, "CapacityReserved", &v)
}

func TestGolden_CapacityCommitted(t *testing.T) {
	v := CapacityCommitted{
		Running: CapacityCommittedRunning{MemoryBytes: 4294967296, CPUMillicores: 3000, Deployments: 9},
		Disk:    CapacityCommittedDisk{RunningBytes: 21474836480, StoppedBytes: 5368709120},
		Ports:   200,
	}
	goldenRoundTrip(t, "CapacityCommitted", &v)
}

func TestGolden_CapacityFree(t *testing.T) {
	v := CapacityFree{MemoryBytes: 3758096384, CPUMillicores: 9000, DiskBytes: 69793218560, Ports: 19800}
	goldenRoundTrip(t, "CapacityFree", &v)
}

func TestGolden_CapacityDeployments(t *testing.T) {
	v := CapacityDeployments{Total: 12, Running: 9, Stopped: 3, Max: 50}
	goldenRoundTrip(t, "CapacityDeployments", &v)
}

func TestGolden_RegisterAgent(t *testing.T) {
	v := RegisterAgent{Version: "0.1.0", APIVersions: []string{"v1"}, MachineID: "bc020a35b7f9cb1382e7b534c68e3c53", CloudInstanceID: "i-0abc123def456"}
	goldenRoundTrip(t, "RegisterAgent", &v)
}

func TestGolden_HostnamesServiceOverlay(t *testing.T) {
	v := HostnamesServiceOverlay{Ports: []PortHostnames{{ContainerPort: 8080, Protocol: "tcp", Hostnames: []string{"blog.customer.com"}}}}
	goldenRoundTrip(t, "HostnamesServiceOverlay", &v)
}

func TestGolden_PortHostnames(t *testing.T) {
	v := PortHostnames{ContainerPort: 8080, Protocol: "tcp", Hostnames: []string{"blog.customer.com"}}
	goldenRoundTrip(t, "PortHostnames", &v)
}

func rawPtr(s string) *json.RawMessage {
	r := json.RawMessage(s)
	return &r
}
