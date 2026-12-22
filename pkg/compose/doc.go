// SPDX-License-Identifier: Apache-2.0

// Package compose parses, interpolates and normalizes compose documents
// into a small model (Project) and checks them against the agent's
// compose policy (Check). It is the agent's source of truth for which
// compose files are accepted, published so other software (for example
// a control plane's linter, or an edition that runs stacks without an
// agent) accepts and rejects exactly the same files with the same rule
// ids (pkg/apitypes Rule* constants). It imports nothing internal.
//
// The parser is deliberately permissive: it records keys the model does
// not represent in Service.Unsupported (dotted paths) instead of
// rejecting them — the policy engine (task 17) decides what is allowed.
// Interpolation resolves ${VAR} from the CP-supplied vars only; the
// agent's own environment is never visible. Nothing is read from the
// agent's filesystem: no env_file, include, extends of local files, or
// build.
//
// compose-go is pinned in go.mod (github.com/compose-spec/compose-go/v2
// v2.15.0). Upgrading it may change normalization behavior; the golden
// files in testdata will show the diff. The loader options used here
// (SkipInclude, SkipExtends, SkipResolveEnvironment, ResolvePaths=false,
// SetProjectName imperative) must be re-checked against the new version
// before upgrading.
package compose
