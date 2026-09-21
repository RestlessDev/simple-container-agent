// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/capacity"
	"github.com/RestlessDev/simple-container-agent/code/internal/compose"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// DryRun performs validate and the admission arithmetic without
// persisting anything (guide §11.1): policy violations are all listed
// with valid:false (the HTTP status stays 200: a dry run reports, it
// does not fail); a capacity refusal sets capacity.fits:false (no
// error). env_secret and registry_auth are not opened (no decryption
// side effects); a ${VAR:?} that would only come from env_secret is
// assumed provided and reported as a warning. The dry run holds no
// reservation.
func (e *Engine) DryRun(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.DryRunResult, error) {
	res := apitypes.DryRunResult{Valid: true, Capacity: apitypes.DryRunCapacity{Fits: true}}

	vars := make(map[string]string, len(req.Env))
	for k, v := range req.Env {
		vars[k] = v
	}
	project, err := compose.Parse(ctx, []byte(req.Compose), vars, req.DeploymentID)
	if err != nil {
		if m := requiredVarRe.FindStringSubmatch(apierr.From(err).Message); len(m) == 2 {
			if _, inEnv := vars[m[1]]; !inEnv {
				// The variable would come from env_secret, which a dry
				// run does not open: assume it is provided.
				vars[m[1]] = "***"
				res.Warnings = append(res.Warnings, "env_secret not opened in dry run")
				project, err = compose.Parse(ctx, []byte(req.Compose), vars, req.DeploymentID)
			}
		}
		if err != nil {
			return res, err
		}
	}

	vs := compose.Check(project, e.deps.Cfg.Policy())
	if len(vs) > 0 {
		res.Valid = false
		res.Violations = toAPIViolations(vs)
	}
	res.Warnings = append(res.Warnings, ignoredKeys(project, vs)...)

	// Admission arithmetic without persisting.
	r := &run{e: e, ctx: ctx, req: req, depID: req.DeploymentID, project: project, willRun: req.Start != nil && *req.Start}
	if err := e.normalizeProject(r); err != nil {
		return res, err
	}
	plan, err := e.demandPlan(r)
	if err != nil {
		return res, err
	}
	demand, err := capacity.DemandOf(req, plan, 0, e.capacityCfg())
	if err != nil {
		return res, err
	}
	res.Budget = apitypes.DryRunBudget{
		MemoryBytes:   demand.MemoryBytes,
		CPUMillicores: demand.CPUMillicores,
		DiskBytes:     demand.DiskBytes,
	}
	res.Ports = demand.Ports
	if err := e.deps.Cap.CheckAdmit(ctx, req.DeploymentID, demand, req.Start != nil && *req.Start); err != nil {
		var ae *apierr.Error
		if errors.As(err, &ae) && ae.Code == apierr.InsufficientCapacity {
			res.Capacity.Fits = false
		} else {
			return res, err
		}
	}

	normalized, err := json.Marshal(req)
	if err != nil {
		return res, err
	}
	res.Normalized = normalized
	return res, nil
}

// toAPIViolations converts compose violations to the API shape.
func toAPIViolations(vs []compose.Violation) []apitypes.Violation {
	out := make([]apitypes.Violation, 0, len(vs))
	for _, v := range vs {
		out = append(out, apitypes.Violation{Rule: v.Rule, Service: v.Service, Path: v.Path, Message: v.Message})
	}
	return out
}

// ignoredKeys returns the unsupported compose keys the policy did not
// reject, as "path ignored" warnings (guide §11.1 dry run example:
// "services.web.deploy.replicas ignored").
func ignoredKeys(p *compose.Project, vs []compose.Violation) []string {
	rejected := map[string]bool{}
	for _, v := range vs {
		rejected[v.Path] = true
	}
	var out []string
	for _, svc := range p.Services {
		for _, u := range svc.Unsupported {
			if !rejected[u] {
				out = append(out, u+" ignored")
			}
		}
	}
	for _, u := range p.Unsupported {
		if !rejected[u] {
			out = append(out, u+" ignored")
		}
	}
	return out
}
