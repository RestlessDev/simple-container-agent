// SPDX-License-Identifier: Apache-2.0

package deployments

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// mapperFixture is the guide §11.1 create example (fixture
// create_request.json) plus the state rows the engine would have stored.
func mapperFixture() (state.Deployment, []state.Service, []state.PortRow, apitypes.DeploymentRequest) {
	spec := apitypes.DeploymentRequest{
		DeploymentID: "hello-1",
		Compose:      "services:\n  web:\n    image: docker.io/library/nginx:alpine\n    ports: [\"80\"]\n",
		Resources: &apitypes.Resources{
			MemoryBytes:    int64Ptr(268435456),
			CPUMillicores:  int64Ptr(250),
			DiskQuotaBytes: int64Ptr(1073741824),
		},
		Services: map[string]apitypes.ServiceOverlay{
			"web": {
				Ports: []apitypes.PortSpec{
					{ContainerPort: 80, Protocol: "tcp", Kind: "http", Hostnames: []string{"hello-1.hosts.example.com"}},
				},
			},
		},
	}
	d := state.Deployment{
		ID:            "hello-1",
		State:         apitypes.StateRunning,
		Revision:      1,
		HostnamesJSON: []byte(`["hello-1.hosts.example.com"]`),
		CreatedAt:     time.Date(2026, 9, 20, 15, 4, 5, 0, time.UTC),
		UpdatedAt:     time.Date(2026, 9, 20, 15, 4, 31, 0, time.UTC),
	}
	services := []state.Service{
		{DeploymentID: "hello-1", Name: "web", ContainerID: "d0f631ca1ddba8db3bcfcb9e057cdc98d0379f1bee00e75a545147a27dadd982",
			ImageRef: "docker.io/library/nginx:alpine", ImageDigest: "sha256:a43c9bd24f792152f6ffdb375910e128c823cffed4a3762337fb6920d442f404",
			State: apitypes.StateRunning},
	}
	ports := []state.PortRow{
		{DeploymentID: "hello-1", Service: "web", ContainerPort: 80, Protocol: "tcp", Kind: "http",
			HostPort: 20417, GroupsJSON: []byte(`["default"]`), HostnamesJSON: []byte(`["hello-1.hosts.example.com"]`)},
	}
	return d, services, ports, spec
}

func TestMapper_EnvRedacted(t *testing.T) {
	d, services, ports, spec := mapperFixture()
	spec.Env = map[string]string{"DB_PASSWORD": "hunter2", "API_KEY": "sk-1234"}
	out := toDeployment(d, services, ports, spec, "10.77.0.7")
	if out.Env["DB_PASSWORD"] != "***" || out.Env["API_KEY"] != "***" {
		t.Fatalf("env not redacted: %v", out.Env)
	}
}

func TestMapper_SealedOmitted(t *testing.T) {
	d, services, ports, spec := mapperFixture()
	spec.EnvSecret = &apitypes.EnvSecret{
		Sealed: apitypes.SealedValue{V: 1, Enc: "enc-secret-1", CT: "ct-secret-1"},
	}
	spec.RegistryAuth = []apitypes.RegistryAuth{
		{Server: "ghcr.io", Sealed: apitypes.SealedValue{V: 1, Enc: "enc-reg-1", CT: "ct-reg-1"}},
	}
	out := toDeployment(d, services, ports, spec, "10.77.0.7")
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, s := range []string{"env_secret", "registry_auth", "enc-secret-1", "ct-secret-1", "enc-reg-1", "ct-reg-1"} {
		if strings.Contains(string(b), s) {
			t.Errorf("response leaks %q", s)
		}
	}
}

func TestMapper_Golden(t *testing.T) {
	d, services, ports, spec := mapperFixture()
	out := toDeployment(d, services, ports, spec, "10.77.0.7")
	got, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	testutil.Golden(t, "mapper_deployment", append(got, '\n'))
}
