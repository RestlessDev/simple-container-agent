// SPDX-License-Identifier: Apache-2.0

// Package compose is the agent's edge over pkg/compose: the public
// parser and policy (which import nothing internal) are re-exported
// here, and their errors are mapped to the API error shape (400
// invalid_compose, 422 policy_violation). translate/ (Podman specgen)
// stays internal.
package compose

import (
	"context"
	"errors"
	"fmt"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	pub "github.com/RestlessDev/simple-container-agent/pkg/compose"
)

// The model and policy types are the public package's.
type (
	Project       = pub.Project
	Service       = pub.Service
	Port          = pub.Port
	ServiceVolume = pub.ServiceVolume
	ServiceNet    = pub.ServiceNet
	Condition     = pub.Condition
	Health        = pub.Health
	ServiceSecret = pub.ServiceSecret
	Network       = pub.Network
	Volume        = pub.Volume
	SecretRef     = pub.SecretRef
	Violation     = pub.Violation
	Policy        = pub.Policy
)

// Dependency conditions.
const (
	ConditionStarted               = pub.ConditionStarted
	ConditionHealthy               = pub.ConditionHealthy
	ConditionCompletedSuccessfully = pub.ConditionCompletedSuccessfully
)

// Parse is pub.Parse with document errors as *apierr.Error (code
// invalid_compose, details from the ParseError).
func Parse(ctx context.Context, yaml []byte, vars map[string]string, name string) (*Project, error) {
	p, err := pub.Parse(ctx, yaml, vars, name)
	if err != nil {
		var pe *pub.ParseError
		if errors.As(err, &pe) {
			ae := apierr.NewCode(apierr.InvalidCompose, pe.Message)
			for _, k := range []string{"line", "size", "name"} {
				if v, ok := pe.Details[k]; ok {
					ae = ae.WithDetails(k, v)
				}
			}
			return nil, ae
		}
		return nil, err
	}
	return p, nil
}

// Check is pub.Check.
func Check(p *Project, pol Policy) []Violation { return pub.Check(p, pol) }

// ToAPIError converts violations into the API error shape: code
// policy_violation with details.violations (spec §12.4).
func ToAPIError(vs []Violation) error {
	api := make([]apitypes.Violation, len(vs))
	for i, v := range vs {
		api[i] = apitypes.Violation{Rule: v.Rule, Service: v.Service, Path: v.Path, Message: v.Message}
	}
	return apierr.NewCode(apierr.PolicyViolation,
		fmt.Sprintf("The compose file violates %d policy rules", len(vs))).
		WithDetails("violations", api)
}
