// SPDX-License-Identifier: Apache-2.0

package capacity

import (
	"fmt"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/compose/translate"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// Demand is what one deployment asks for. Integers only (bytes,
// millicores): no float drift in comparisons.
type Demand struct {
	MemoryBytes   int64
	DiskBytes     int64
	CPUMillicores int64
	Ports         int
}

// DemandOf computes the demand of a deployment request: memory from the
// overlay, else the stack budget divided among services without a limit,
// else the agent default (guide §11.1 "Mandatory memory limit"); CPU from
// the plan's quotas; disk from volume quotas plus layer quotas plus the
// image estimate; ports from the plan's published ports (ranges already
// expanded). An undeterminable memory limit is a 400 invalid_request
// naming services.<name>.resources.memory_bytes, not a capacity error.
func DemandOf(req apitypes.DeploymentRequest, plan *translate.Plan, imageBytes int64, cfg Config) (Demand, error) {
	var d Demand

	budgetSet := req.Resources != nil && req.Resources.MemoryBytes != nil
	var budget int64
	if budgetSet {
		budget = *req.Resources.MemoryBytes
	}
	if budgetSet && budget == 0 {
		// An explicit zero budget caps the whole stack at 0.
		d.MemoryBytes = 0
	} else {
		// n = services without an overlay memory limit; the budget is
		// divided among them.
		n := 0
		for _, c := range plan.Containers {
			if !overlayMemSet(req, c.Service) {
				n++
			}
		}
		for _, c := range plan.Containers {
			if ovr, ok := overlayMem(req, c.Service); ok {
				d.MemoryBytes += ovr
				continue
			}
			if budgetSet {
				d.MemoryBytes += budget / int64(n)
				continue
			}
			mem := c.Spec.Limits.MemoryBytes
			if mem == 0 {
				mem = cfg.DefaultMemoryBytes
			}
			if mem == 0 {
				return Demand{}, apierr.NewCode(apierr.InvalidRequest,
					fmt.Sprintf("no memory limit can be determined for service %s", c.Service)).
					WithDetails("parameter", "services."+c.Service+".resources.memory_bytes")
			}
			d.MemoryBytes += mem
		}
		if budgetSet && d.MemoryBytes > budget {
			// The parent cgroup caps the stack at the budget; the budget
			// is the upper bound of what the deployment can use.
			d.MemoryBytes = budget
		}
	}

	for _, c := range plan.Containers {
		if q := c.Spec.Limits.CPUQuotaMicros; q > 0 {
			d.CPUMillicores += q * 1000 / c.Spec.Limits.CPUPeriodMicros
		}
	}

	for _, v := range req.Volumes {
		if v.QuotaBytes != nil {
			d.DiskBytes += *v.QuotaBytes
		}
	}
	for _, s := range req.Services {
		if s.Resources != nil && s.Resources.LayerQuotaBytes != nil {
			d.DiskBytes += *s.Resources.LayerQuotaBytes
		}
	}
	d.DiskBytes += imageBytes

	for _, c := range plan.Containers {
		d.Ports += len(c.Spec.Ports)
	}
	return d, nil
}

// overlayMemSet reports whether the request sets an overlay memory limit
// for the service.
func overlayMemSet(req apitypes.DeploymentRequest, service string) bool {
	_, ok := overlayMem(req, service)
	return ok
}

// overlayMem returns the overlay memory limit of a service, if set.
func overlayMem(req apitypes.DeploymentRequest, service string) (int64, bool) {
	ovr, ok := req.Services[service]
	if !ok || ovr.Resources == nil || ovr.Resources.MemoryBytes == nil {
		return 0, false
	}
	return *ovr.Resources.MemoryBytes, true
}
