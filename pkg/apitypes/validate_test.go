// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"strconv"
	"strings"
	"testing"
)

func validReq() *DeploymentRequest {
	return &DeploymentRequest{
		DeploymentID: "app-1",
		Compose:      "services:\n  web:\n    image: nginx\n",
	}
}

func TestValidate_Table(t *testing.T) {
	tooManyPorts := make([]PortSpec, 129)
	for i := range tooManyPorts {
		tooManyPorts[i] = PortSpec{ContainerPort: 1000 + i, Protocol: "tcp", Kind: "tcp"}
	}
	tooManyServices := make(map[string]ServiceOverlay, 33)
	for i := 0; i < 33; i++ {
		tooManyServices["svc"+strconv.Itoa(i)] = ServiceOverlay{}
	}
	tooManyLabels := make(map[string]string, 33)
	for i := 0; i < 33; i++ {
		tooManyLabels["k"+strconv.Itoa(i)] = "v"
	}

	cases := []struct {
		name string
		mut  func(*DeploymentRequest)
		want []string // substrings of the error, one per expected field error
	}{
		{"id uppercase", func(r *DeploymentRequest) { r.DeploymentID = "App" }, []string{"deployment_id"}},
		{"id empty", func(r *DeploymentRequest) { r.DeploymentID = "" }, []string{"deployment_id"}},
		{"id 64 chars", func(r *DeploymentRequest) { r.DeploymentID = strings.Repeat("a", 64) }, []string{"deployment_id"}},
		{"id leading dash", func(r *DeploymentRequest) { r.DeploymentID = "-app" }, []string{"deployment_id"}},
		{"empty compose no restore", func(r *DeploymentRequest) { r.Compose = "" }, []string{"compose"}},
		{"restore with compose", func(r *DeploymentRequest) {
			r.RestoreFrom = &RestoreFrom{Target: "b2", BackupID: "2026-09-20T03-00-00Z", SealedKey: SealedValue{V: 1, Enc: "e", CT: "c"}}
		}, []string{"restore_from"}},
		{"overrides without restore", func(r *DeploymentRequest) {
			r.Overrides = &RestoreOverrides{}
		}, []string{"overrides"}},
		{"compose over max", func(r *DeploymentRequest) { r.Compose = strings.Repeat("a", MaxComposeBytes+1) }, []string{"compose"}},
		{"zero memory", func(r *DeploymentRequest) {
			r.Resources = &Resources{MemoryBytes: int64Ptr(0)}
		}, []string{"resources.memory_bytes"}},
		{"negative cpu", func(r *DeploymentRequest) {
			r.Resources = &Resources{CPUMillicores: int64Ptr(-1)}
		}, []string{"resources.cpu_millicores"}},
		{"zero disk quota", func(r *DeploymentRequest) {
			r.Resources = &Resources{DiskQuotaBytes: int64Ptr(0)}
		}, []string{"resources.disk_quota_bytes"}},
		{"bad protocol", func(r *DeploymentRequest) {
			r.Services = map[string]ServiceOverlay{"web": {Ports: []PortSpec{{ContainerPort: 80, Protocol: "sctp", Kind: "tcp"}}}}
		}, []string{"services.web.ports[0].protocol"}},
		{"bad kind", func(r *DeploymentRequest) {
			r.Services = map[string]ServiceOverlay{"web": {Ports: []PortSpec{{ContainerPort: 80, Protocol: "tcp", Kind: "grpc"}}}}
		}, []string{"services.web.ports[0].kind"}},
		{"bad egress", func(r *DeploymentRequest) {
			r.Network = &NetworkSettings{Egress: "all"}
		}, []string{"network.egress"}},
		{"bad on_failure", func(r *DeploymentRequest) {
			r.PostDeploy = []PostDeployStep{{Service: "web", Script: "x", OnFailure: "warn"}}
		}, []string{"post_deploy[0].on_failure"}},
		{"bad run", func(r *DeploymentRequest) {
			r.PostDeploy = []PostDeployStep{{Service: "web", Script: "x", OnFailure: "ignore", Run: "always"}}
		}, []string{"post_deploy[0].run"}},
		{"timeout 0", func(r *DeploymentRequest) {
			r.PostDeploy = []PostDeployStep{{Service: "web", Script: "x", OnFailure: "ignore", TimeoutS: intPtr(0)}}
		}, []string{"post_deploy[0].timeout_s"}},
		{"timeout 901", func(r *DeploymentRequest) {
			r.PostDeploy = []PostDeployStep{{Service: "web", Script: "x", OnFailure: "ignore", TimeoutS: intPtr(901)}}
		}, []string{"post_deploy[0].timeout_s"}},
		{"missing service", func(r *DeploymentRequest) {
			r.PostDeploy = []PostDeployStep{{Script: "x", OnFailure: "ignore"}}
		}, []string{"post_deploy[0].service"}},
		{"missing script", func(r *DeploymentRequest) {
			r.PostDeploy = []PostDeployStep{{Service: "web", OnFailure: "ignore"}}
		}, []string{"post_deploy[0].script"}},
		{"bad consistency", func(r *DeploymentRequest) {
			r.Backup = &BackupSettings{Target: "b2", Schedule: "0 3 * * *", Retain: 7, Consistency: "crash"}
		}, []string{"backup.consistency"}},
		{"hostname -a.com", func(r *DeploymentRequest) { r.Hostnames = []string{"-a.com"} }, []string{"hostnames[0]"}},
		{"hostname a..com", func(r *DeploymentRequest) { r.Hostnames = []string{"a..com"} }, []string{"hostnames[0]"}},
		{"hostname *.*.com", func(r *DeploymentRequest) { r.Hostnames = []string{"*.*.com"} }, []string{"hostnames[0]"}},
		{"hostname foo.*", func(r *DeploymentRequest) { r.Hostnames = []string{"foo.*"} }, []string{"hostnames[0]"}},
		{"hostname upper case", func(r *DeploymentRequest) { r.Hostnames = []string{"Blog.Customer.com"} }, []string{"hostnames[0]"}},
		{"duplicate port", func(r *DeploymentRequest) {
			r.Services = map[string]ServiceOverlay{"web": {Ports: []PortSpec{
				{ContainerPort: 80, Protocol: "tcp", Kind: "http"},
				{ContainerPort: 80, Protocol: "tcp", Kind: "http"},
			}}}
		}, []string{"services.web.ports[1]"}},
		{"port 0", func(r *DeploymentRequest) {
			r.Services = map[string]ServiceOverlay{"web": {Ports: []PortSpec{{ContainerPort: 0, Protocol: "tcp", Kind: "tcp"}}}}
		}, []string{"services.web.ports[0].container_port"}},
		{"port 65536", func(r *DeploymentRequest) {
			r.Services = map[string]ServiceOverlay{"web": {Ports: []PortSpec{{ContainerPort: 65536, Protocol: "tcp", Kind: "tcp"}}}}
		}, []string{"services.web.ports[0].container_port"}},
		{"too many ports", func(r *DeploymentRequest) {
			r.Services = map[string]ServiceOverlay{"web": {Ports: tooManyPorts}}
		}, []string{"services"}},
		{"too many services", func(r *DeploymentRequest) { r.Services = tooManyServices }, []string{"services"}},
		{"bad env name", func(r *DeploymentRequest) {
			r.Env = map[string]string{"1BAD": "x"}
		}, []string{"env.1BAD"}},
		{"too many labels", func(r *DeploymentRequest) { r.Labels = tooManyLabels }, []string{"labels"}},
		{"label key over 63", func(r *DeploymentRequest) {
			r.Labels = map[string]string{strings.Repeat("k", 64): "v"}
		}, []string{"labels."}},
		{"label value over 253", func(r *DeploymentRequest) {
			r.Labels = map[string]string{"k": strings.Repeat("v", 254)}
		}, []string{"labels.k"}},
		{"bad service name", func(r *DeploymentRequest) {
			r.Services = map[string]ServiceOverlay{"-web": {}}
		}, []string{"services.-web"}},
		{"bad volume name", func(r *DeploymentRequest) {
			r.Volumes = map[string]VolumeOverlay{"pg data": {}}
		}, []string{"volumes.pg data"}},
		{"zero volume quota", func(r *DeploymentRequest) {
			r.Volumes = map[string]VolumeOverlay{"pgdata": {QuotaBytes: int64Ptr(0)}}
		}, []string{"volumes.pgdata.quota_bytes"}},
		{"restore missing target", func(r *DeploymentRequest) {
			r.Compose = ""
			r.RestoreFrom = &RestoreFrom{BackupID: "2026-09-20T03-00-00Z", SealedKey: SealedValue{V: 1, Enc: "e", CT: "c"}}
		}, []string{"restore_from.target"}},
		{"restore bad backup id", func(r *DeploymentRequest) {
			r.Compose = ""
			r.RestoreFrom = &RestoreFrom{Target: "b2", BackupID: "nope", SealedKey: SealedValue{V: 1, Enc: "e", CT: "c"}}
		}, []string{"restore_from.backup_id"}},
		{"restore missing key", func(r *DeploymentRequest) {
			r.Compose = ""
			r.RestoreFrom = &RestoreFrom{Target: "b2", BackupID: "2026-09-20T03-00-00Z"}
		}, []string{"restore_from.sealed_key"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := validReq()
			tc.mut(r)
			err := r.Validate()
			if err == nil {
				t.Fatalf("Validate() succeeded, want error containing %v", tc.want)
			}
			_, ok := err.(*ValidationError)
			if !ok {
				t.Fatalf("error type %T, want *ValidationError", err)
			}
			msg := err.Error()
			for _, w := range tc.want {
				if !strings.Contains(msg, w) {
					t.Errorf("error %q does not mention %q", msg, w)
				}
			}
		})
	}
}

func TestValidate_ReportsMultipleErrors(t *testing.T) {
	r := validReq()
	r.DeploymentID = "App"
	r.Compose = ""
	r.Services = map[string]ServiceOverlay{"web": {Ports: []PortSpec{
		{ContainerPort: 80, Protocol: "tcp", Kind: "http"},
		{ContainerPort: 80, Protocol: "tcp", Kind: "http"},
		{ContainerPort: 81, Protocol: "sctp", Kind: "tcp"},
	}}}
	err := r.Validate()
	ve, ok := err.(*ValidationError)
	if !ok {
		t.Fatalf("error type %T, want *ValidationError", err)
	}
	if len(ve.Fields) < 4 {
		t.Errorf("got %d field errors, want >= 4: %v", len(ve.Fields), ve.Fields)
	}
	paths := map[string]bool{}
	for _, f := range ve.Fields {
		paths[f.Path] = true
	}
	for _, want := range []string{"deployment_id", "compose", "services.web.ports[1]", "services.web.ports[2].protocol"} {
		if !paths[want] {
			t.Errorf("missing error path %q in %v", want, ve.Fields)
		}
	}
}

func int64Ptr(v int64) *int64 { return &v }
func intPtr(v int) *int       { return &v }
