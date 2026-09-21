// SPDX-License-Identifier: Apache-2.0

// Package compose parses, interpolates and normalizes compose documents
// into a small internal model (Project) that the rest of the agent uses.
// Later tasks never touch compose-go types directly.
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
