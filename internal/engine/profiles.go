// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/compose"
	"github.com/RestlessDev/simple-container-agent/internal/compose/translate"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Gated features a deployment overlay can request (guide §12.5). Each
// needs the operator's local setting AND the fleet config's flag; the
// local setting is the ceiling.
const (
	FeatureNestedContainers = "nested_containers"
	FeatureAllowSetuid      = "allow_setuid"
	FeatureImageBuilds      = "image_builds"
)

// FeatureGate reports whether a gated feature is usable now, with the
// reason when it is not ("disabled in local config", "not enabled in
// fleet config", a failed host preflight).
type FeatureGate interface {
	Feature(ctx context.Context, name string) (bool, string)
}

// feature asks the gate; no gate means every gated feature is off.
func (e *Engine) feature(ctx context.Context, name string) (bool, string) {
	if e.deps.Features == nil {
		return false, "disabled in local config"
	}
	return e.deps.Features.Feature(ctx, name)
}

// wantsNested reports whether any service of the request asks for the
// nested profile.
func wantsNested(req apitypes.DeploymentRequest) bool {
	for _, s := range req.Services {
		if s.Profile == apitypes.ProfileNested {
			return true
		}
	}
	return false
}

// profilesFor maps the request's overlay onto translate profiles. The
// gates are checked at admission (overlayViolations); plans rebuilt
// later from the stored spec keep what was admitted.
func profilesFor(req apitypes.DeploymentRequest) map[string]translate.ServiceProfile {
	var out map[string]translate.ServiceProfile
	for name, s := range req.Services {
		p := translate.ServiceProfile{
			Nested:      s.Profile == apitypes.ProfileNested,
			Builder:     s.Profile == apitypes.ProfileBuilder,
			AllowSetuid: s.AllowSetuid != nil && *s.AllowSetuid,
		}
		if p.Nested || p.Builder || p.AllowSetuid {
			if out == nil {
				out = map[string]translate.ServiceProfile{}
			}
			out[name] = p
		}
	}
	return out
}

// nestedSettings are the local settings of the nested profile.
func (e *Engine) nestedSettings() translate.NestedSettings {
	return translate.NestedSettings{
		SeccompProfile:  e.deps.Cfg.Nested.SeccompProfile,
		AppArmorProfile: e.deps.Cfg.Nested.AppArmorProfile,
		PidsLimit:       e.deps.Cfg.Limits.NestedPidsLimit,
	}
}

// idmapBlocksFor is how many userns blocks the request needs: a nested
// service needs room for subordinate ids.
func (e *Engine) idmapBlocksFor(req apitypes.DeploymentRequest) int {
	if wantsNested(req) {
		return max(e.deps.Cfg.Nested.IDMapBlocks, 2)
	}
	return 1
}

// overlayViolations checks the CP overlay's gated requests: the nested
// and builder profiles and allow_setuid, and overlays naming services the compose
// file lacks.
func (e *Engine) overlayViolations(ctx context.Context, req apitypes.DeploymentRequest, p *compose.Project) []compose.Violation {
	var vs []compose.Violation
	names := make([]string, 0, len(req.Services))
	for n := range req.Services {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		s := req.Services[name]
		if !projectHasService(p, name) && (s.Profile != "" || s.AllowSetuid != nil || s.BackupHooks != nil) {
			vs = append(vs, compose.Violation{
				Rule: apitypes.RuleNameInvalid, Service: name, Path: "services." + name,
				Message: fmt.Sprintf("overlay names service %q, which the compose file does not define", name),
			})
			continue
		}
		if s.Profile == apitypes.ProfileNested {
			if ok, why := e.feature(ctx, FeatureNestedContainers); !ok {
				vs = append(vs, compose.Violation{
					Rule: apitypes.RuleNestedNotAllowed, Service: name, Path: "services." + name + ".profile",
					Message: "the nested profile is not allowed: " + why,
				})
			}
		}
		if s.Profile == apitypes.ProfileBuilder {
			if ok, why := e.feature(ctx, FeatureImageBuilds); !ok {
				vs = append(vs, compose.Violation{
					Rule: apitypes.RuleBuilderNotAllowed, Service: name, Path: "services." + name + ".profile",
					Message: "the builder profile is not allowed: " + why,
				})
			}
		}
		if s.AllowSetuid != nil && *s.AllowSetuid {
			if ok, why := e.feature(ctx, FeatureAllowSetuid); !ok {
				vs = append(vs, compose.Violation{
					Rule: apitypes.RuleSetuidNotAllowed, Service: name, Path: "services." + name + ".allow_setuid",
					Message: "allow_setuid is not allowed: " + why,
				})
			}
		}
	}
	return vs
}

// policyViolations runs the compose policy on the project with the
// overlay's memory limits applied (so shm_size is checked against the
// limit the container will really get) plus the overlay checks, sorted
// like compose.Check.
func (e *Engine) policyViolations(ctx context.Context, req apitypes.DeploymentRequest, p *compose.Project) []compose.Violation {
	cp := *p
	cp.Services = append([]compose.Service(nil), p.Services...)
	applyOverlayLimits(req, &cp)
	vs := compose.Check(&cp, e.deps.Cfg.Policy())
	vs = append(vs, e.overlayViolations(ctx, req, p)...)
	sort.SliceStable(vs, func(i, j int) bool {
		if vs[i].Service != vs[j].Service {
			return vs[i].Service < vs[j].Service
		}
		if vs[i].Rule != vs[j].Rule {
			return vs[i].Rule < vs[j].Rule
		}
		return vs[i].Path < vs[j].Path
	})
	return vs
}

// errIDMap maps the store's userns-range errors to API errors.
func errIDMap(err error) error {
	switch {
	case errors.Is(err, state.ErrIDMapExhausted):
		return apierr.NewCode(apierr.InsufficientCapacity, "no free user-namespace id range for this deployment").
			WithDetails("resource", "idmap")
	case errors.Is(err, state.ErrConflict):
		return apierr.NewCode(apierr.Conflict,
			"the nested profile needs a larger user-namespace range than this deployment has, and the ids after "+
				"it are in use; back it up and restore it as a new deployment with the profile set").
			WithDetails("reason", "idmap_range")
	}
	return err
}
