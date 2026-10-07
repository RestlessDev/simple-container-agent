// SPDX-License-Identifier: Apache-2.0

package client

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestOpenAPI_CoversAllRoutes is the OpenAPI drift guard (task 47b): the
// hand-written docs/api/openapi.yaml must cover every route the server
// actually registers, and may not advertise a route that does not exist.
// It compares in both directions against Server.Routes() on a fully
// registered test server -- the same list the SDK contract test (task 39)
// uses, so client coverage, the OpenAPI spec, and the real routes cannot
// drift apart.
func TestOpenAPI_CoversAllRoutes(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()
	realOps := map[string]bool{}
	for _, r := range ts.api.Routes() {
		parts := strings.SplitN(r, " ", 2)
		if len(parts) != 2 {
			continue // the bare "/" catch-all
		}
		realOps[parts[0]+" "+parts[1]] = true
	}

	specOps := openAPIRoutes(t)
	if len(specOps) == 0 {
		t.Fatal("openapi.yaml exposes no (path,method) pairs")
	}
	var missingInSpec, missingInCode []string
	for r := range realOps {
		if !specOps[r] {
			missingInSpec = append(missingInSpec, r)
		}
	}
	for r := range specOps {
		if !realOps[r] {
			missingInCode = append(missingInCode, r)
		}
	}
	if len(missingInCode) > 0 {
		for _, r := range missingInCode {
			t.Errorf("docs/api/openapi.yaml advertises %q which is not a registered route", r)
		}
	}
	if len(missingInSpec) > 0 {
		for _, r := range missingInSpec {
			t.Errorf("registered route %q is missing from docs/api/openapi.yaml", r)
		}
	}
}

// openAPIRoutes parses docs/api/openapi.yaml and returns "METHOD /path" for
// every operation.
func openAPIRoutes(t *testing.T) map[string]bool {
	t.Helper()
	cand := openAPIPath(t)
	raw, err := os.ReadFile(cand)
	if err != nil {
		t.Fatalf("read %s: %v", cand, err)
	}
	var root struct {
		Paths map[string]map[string]*yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &root); err != nil {
		t.Fatalf("parse %s: %v", cand, err)
	}
	out := map[string]bool{}
	for path, methods := range root.Paths {
		for m := range methods {
			switch strings.ToLower(m) {
			case "get", "post", "put", "patch", "delete":
				out[strings.ToUpper(m)+" "+path] = true
			}
		}
	}
	return out
}

// openAPIPath locates docs/api/openapi.yaml by walking up from the test's
// working directory to the repo root.
func openAPIPath(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	dir := wd
	for {
		cand := filepath.Join(dir, "docs", "api", "openapi.yaml")
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("docs/api/openapi.yaml not found walking up from %s", wd)
		}
		dir = parent
	}
}
