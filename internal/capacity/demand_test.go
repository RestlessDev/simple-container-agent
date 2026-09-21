// SPDX-License-Identifier: Apache-2.0

package capacity

import (
	"errors"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/compose/translate"
	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// planWith builds a plan whose containers carry the given limits and
// ports, in order.
func planWith(containers ...podman.ContainerSpec) *translate.Plan {
	p := &translate.Plan{}
	for i, c := range containers {
		if c.Name == "" {
			c.Name = c.Labels["com.docker.compose.service"]
		}
		p.Containers = append(p.Containers, translate.ContainerPlan{Spec: c, Service: c.Labels["com.docker.compose.service"]})
		_ = i
	}
	return p
}

func svcSpec(name string) podman.ContainerSpec {
	return podman.ContainerSpec{Name: name, Labels: map[string]string{"com.docker.compose.service": name}}
}

func TestDemandOf_UsesOverlayThenBudgetThenDefault(t *testing.T) {
	cfg := defaultCfg()

	t.Run("overlay wins", func(t *testing.T) {
		mem := int64(1 << 30)
		req := apitypes.DeploymentRequest{
			Services: map[string]apitypes.ServiceOverlay{
				"web": {Resources: &apitypes.ServiceResources{MemoryBytes: &mem}},
			},
		}
		plan := planWith(svcSpec("web"))
		d, err := DemandOf(req, plan, 0, cfg)
		if err != nil {
			t.Fatalf("DemandOf: %v", err)
		}
		if d.MemoryBytes != 1<<30 {
			t.Fatalf("MemoryBytes = %d, want %d", d.MemoryBytes, 1<<30)
		}
	})

	t.Run("budget divided among services without a limit", func(t *testing.T) {
		budget := int64(2 << 30)
		req := apitypes.DeploymentRequest{Resources: &apitypes.Resources{MemoryBytes: &budget}}
		plan := planWith(svcSpec("web"), svcSpec("db"))
		d, err := DemandOf(req, plan, 0, cfg)
		if err != nil {
			t.Fatalf("DemandOf: %v", err)
		}
		if d.MemoryBytes != 2<<30 {
			t.Fatalf("MemoryBytes = %d, want %d", d.MemoryBytes, 2<<30)
		}
	})

	t.Run("agent default", func(t *testing.T) {
		req := apitypes.DeploymentRequest{}
		plan := planWith(svcSpec("web"), svcSpec("db"))
		d, err := DemandOf(req, plan, 0, cfg)
		if err != nil {
			t.Fatalf("DemandOf: %v", err)
		}
		if d.MemoryBytes != 1<<30 {
			t.Fatalf("MemoryBytes = %d, want %d (2 x 512 MiB default)", d.MemoryBytes, 1<<30)
		}
	})
}

func TestDemandOf_ComposeLimitsAreRequestsClampedByOverlay(t *testing.T) {
	overlay := int64(1 << 30)
	req := apitypes.DeploymentRequest{
		Services: map[string]apitypes.ServiceOverlay{
			"web": {Resources: &apitypes.ServiceResources{MemoryBytes: &overlay}},
		},
	}
	// The plan reflects translate's effective limit: compose 2 GiB clamped
	// to the 1 GiB overlay.
	web := svcSpec("web")
	web.Limits.MemoryBytes = 1 << 30
	plan := planWith(web)

	d, err := DemandOf(req, plan, 0, defaultCfg())
	if err != nil {
		t.Fatalf("DemandOf: %v", err)
	}
	if d.MemoryBytes != 1<<30 {
		t.Fatalf("MemoryBytes = %d, want %d (clamped to overlay)", d.MemoryBytes, 1<<30)
	}
}

func TestDemandOf_NoMemoryLimitAndDefaultsDisabledIs400InvalidRequest(t *testing.T) {
	cfg := defaultCfg()
	cfg.DefaultMemoryBytes = 0
	req := apitypes.DeploymentRequest{}
	plan := planWith(svcSpec("web"))

	_, err := DemandOf(req, plan, 0, cfg)
	var ae *apierr.Error
	if !errors.As(err, &ae) {
		t.Fatalf("err = %v, want *apierr.Error", err)
	}
	if ae.Code != apierr.InvalidRequest {
		t.Fatalf("code = %q, want invalid_request", ae.Code)
	}
	if ae.Status != 400 {
		t.Fatalf("status = %d, want 400", ae.Status)
	}
	if ae.Details["parameter"] != "services.web.resources.memory_bytes" {
		t.Fatalf("parameter = %v, want services.web.resources.memory_bytes", ae.Details["parameter"])
	}
}

func TestDemandOf_BudgetIsUpperBoundWhenLargerThanServiceSum(t *testing.T) {
	mem := int64(1 << 30)
	budget := int64(3 << 30)
	req := apitypes.DeploymentRequest{
		Resources: &apitypes.Resources{MemoryBytes: &budget},
		Services: map[string]apitypes.ServiceOverlay{
			"web": {Resources: &apitypes.ServiceResources{MemoryBytes: &mem}},
			"db":  {Resources: &apitypes.ServiceResources{MemoryBytes: &mem}},
		},
	}
	plan := planWith(svcSpec("web"), svcSpec("db"))

	d, err := DemandOf(req, plan, 0, defaultCfg())
	if err != nil {
		t.Fatalf("DemandOf: %v", err)
	}
	if d.MemoryBytes != 2<<30 {
		t.Fatalf("MemoryBytes = %d, want %d (service sum, budget is only the upper bound)", d.MemoryBytes, 2<<30)
	}
}

func TestDemandOf_DiskIsQuotasPlusLayerQuotasPlusImage(t *testing.T) {
	volQuota := int64(8 << 30)
	layerQuota := int64(1 << 30)
	req := apitypes.DeploymentRequest{
		Volumes: map[string]apitypes.VolumeOverlay{"pgdata": {QuotaBytes: &volQuota}},
		Services: map[string]apitypes.ServiceOverlay{
			"web": {Resources: &apitypes.ServiceResources{LayerQuotaBytes: &layerQuota}},
		},
	}
	plan := planWith(svcSpec("web"))

	d, err := DemandOf(req, plan, 1<<30, defaultCfg())
	if err != nil {
		t.Fatalf("DemandOf: %v", err)
	}
	if d.DiskBytes != 10<<30 {
		t.Fatalf("DiskBytes = %d, want %d", d.DiskBytes, 10<<30)
	}
}

func TestDemandOf_PortsCountsPublishedPortsIncludingExpandedRanges(t *testing.T) {
	web := svcSpec("web")
	web.Ports = []podman.PortPublish{
		{ContainerPort: 8000, Protocol: "tcp"},
		{ContainerPort: 8001, Protocol: "tcp"},
		{ContainerPort: 8002, Protocol: "tcp"},
		{ContainerPort: 9000, Protocol: "udp"},
	}
	db := svcSpec("db")
	db.Ports = []podman.PortPublish{{ContainerPort: 5432, Protocol: "tcp"}}
	plan := planWith(web, db)

	d, err := DemandOf(apitypes.DeploymentRequest{}, plan, 0, defaultCfg())
	if err != nil {
		t.Fatalf("DemandOf: %v", err)
	}
	if d.Ports != 5 {
		t.Fatalf("Ports = %d, want 5 (4 + 1, ranges already expanded)", d.Ports)
	}
}

func TestDemandOf_MillicoresFromIntegers(t *testing.T) {
	t.Run("overlay cpu_millicores", func(t *testing.T) {
		cpu := int64(1500)
		req := apitypes.DeploymentRequest{
			Services: map[string]apitypes.ServiceOverlay{
				"web": {Resources: &apitypes.ServiceResources{CPUMillicores: &cpu}},
			},
		}
		web := svcSpec("web")
		web.Limits.CPUQuotaMicros = 150000
		web.Limits.CPUPeriodMicros = 100000
		d, err := DemandOf(req, planWith(web), 0, defaultCfg())
		if err != nil {
			t.Fatalf("DemandOf: %v", err)
		}
		if d.CPUMillicores != 1500 {
			t.Fatalf("CPUMillicores = %d, want 1500", d.CPUMillicores)
		}
	})

	t.Run("compose cpus", func(t *testing.T) {
		web := svcSpec("web")
		web.Limits.CPUQuotaMicros = 150000
		web.Limits.CPUPeriodMicros = 100000
		d, err := DemandOf(apitypes.DeploymentRequest{}, planWith(web), 0, defaultCfg())
		if err != nil {
			t.Fatalf("DemandOf: %v", err)
		}
		if d.CPUMillicores != 1500 {
			t.Fatalf("CPUMillicores = %d, want 1500", d.CPUMillicores)
		}
	})
}
