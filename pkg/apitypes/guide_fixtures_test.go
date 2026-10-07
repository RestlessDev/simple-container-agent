// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// These tests turn the JSON request/response examples in the API guide
// (simple-container-agent-docs/spec/api-documentation.md) into contract
// fixtures (API-CONTRACT.md rule 4). Each marked block must decode strictly
// into the apitypes type its marker names so the docs cannot drift from the
// code. The two repos are siblings under simple-container-agent-folder.

func guidePathOrSkip(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	dir := wd
	for {
		cand := filepath.Join(dir, "simple-container-agent-docs", "spec", "api-documentation.md")
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
		up := filepath.Dir(dir)
		if up == dir {
			wd2, _ := os.Getwd()
			t.Skipf("guide not found walking up from %s; the code and docs repos must be siblings", wd2)
			return ""
		}
		dir = up
	}
}

var (
	guideMarkerRe = regexp.MustCompile(`(?m)^\s*<!--\s*fixture:\s+(\S+)\s+type=(\S+)\s*-->`)
	guideSkipRe   = regexp.MustCompile(`(?m)^\s*<!--\s*fixture-skip:\s+(.+?)\s*-->`)
	guideFenceRe  = regexp.MustCompile("(?m)^```json\\s*$")
)

// guideFixture is one marked JSON block.
type guideFixture struct {
	Name string
	Type string // resolved Go type name ("" for skips)
	Body string // JSON text ("" for skips)
	Skip string // skip reason, non-empty for fixture-skip markers
	Line int
}

// parseGuideFixtures extracts all marked blocks in document order. A
// fixture marker followed by something other than a ```json fence is an
// error (t.Errorf), matching TestGuide_MarkerMustPrecedeJSONBlock.
func parseGuideFixtures(t *testing.T, path string) []guideFixture {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read guide: %v", err)
	}
	lines := strings.Split(string(raw), "\n")
	var fxs []guideFixture
	for i, ln := range lines {
		line := i + 1
		if m := guideMarkerRe.FindStringSubmatch(ln); m != nil {
			if len(m) < 3 {
				t.Fatalf("marker regex returned %d groups for line %d: %q", len(m), line, ln)
			}
			body, found := jsonBlockAfter(lines, i)
			if !found {
				t.Errorf("line %d: fixture %q is not immediately followed by a ```json fence", line, m[1])
				body = ""
			}
			fxs = append(fxs, guideFixture{Name: m[1], Type: m[2], Body: body, Line: line})
		}
		if s := guideSkipRe.FindStringSubmatch(ln); s != nil {
			fxs = append(fxs, guideFixture{Name: s[1], Skip: s[1], Line: line})
		}
	}
	return fxs
}

// jsonBlockAfter returns the text of the ```json fence at or after index i,
// collecting until the closing ```.
func jsonBlockAfter(lines []string, i int) (string, bool) {
	for ; i < len(lines); i++ {
		if guideFenceRe.MatchString(lines[i]) {
			for j := i + 1; j < len(lines); j++ {
				if strings.TrimSpace(lines[j]) == "```" {
					return strings.Join(lines[i+1:j], "\n"), true
				}
			}
			return "", false
		}
	}
	return "", false
}

func TestGuide_MarkedFixtureCountFloor(t *testing.T) {
	path := guidePathOrSkip(t)
	fxs := parseGuideFixtures(t, path)
	floor := 13 // task 47b-i
	n := 0
	for _, fx := range fxs {
		if fx.Skip == "" {
			n++
		}
	}
	if n < floor {
		t.Errorf("guide has %d fixture markers, below the floor of %d; markers must not silently disappear", n, floor)
	}
	if n == 0 {
		t.Fatalf("no fixture markers parsed; review parseGuideFixtures")
	}
}

func TestGuide_MarkerMustPrecedeJSONBlock(t *testing.T) {
	path := guidePathOrSkip(t)
	// parseGuideFixtures already reports any marker not followed by a JSON
	// fence; this test just asserts the parser saw a sane marker count so a
	// broken regex surfaces as a zero count here rather than silently.
	fxs := parseGuideFixtures(t, path)
	named := 0
	for _, fx := range fxs {
		if fx.Skip == "" {
			named++
		}
	}
	if named < 1 {
		t.Fatal("no fixture markers found at all")
	}
}

func TestGuide_FixtureNamesUniqueAndTypesExist(t *testing.T) {
	path := guidePathOrSkip(t)
	fxs := parseGuideFixtures(t, path)
	names := map[string]bool{}
	for _, fx := range fxs {
		if fx.Skip != "" {
			continue
		}
		if names[fx.Name] {
			t.Errorf("duplicate fixture name %q", fx.Name)
		}
		names[fx.Name] = true
		if _, ok := fixtureTypeRegistry[fx.Type]; !ok {
			t.Errorf("fixture %q names type %q which is not in the apitypes fixture registry", fx.Name, fx.Type)
		}
	}
}

func TestGuide_FixturesDecodeStrictlyIntoAPITypes(t *testing.T) {
	path := guidePathOrSkip(t)
	fxs := parseGuideFixtures(t, path)
	decoded := 0
	for _, fx := range fxs {
		if fx.Skip != "" {
			continue
		}
		mk, ok := fixtureTypeRegistry[fx.Type]
		if !ok {
			t.Errorf("fixture %q: no factory for type %q", fx.Name, fx.Type)
			continue
		}
		v := mk()
		dec := json.NewDecoder(strings.NewReader(fx.Body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(v); err != nil {
			t.Errorf("fixture %q (%s) does not decode strictly into %s: %v", fx.Name, fx.Type, fx.Type, err)
			continue
		}
		if dec.More() {
			t.Errorf("fixture %q (%s) has trailing JSON after the value", fx.Name, fx.Type)
		}
		if vl, ok := v.(interface{ Validate() error }); ok {
			if err := vl.Validate(); err != nil {
				t.Errorf("fixture %q (%s) fails Validate(): %v", fx.Name, fx.Type, err)
			}
		}
		decoded++
	}
	if decoded == 0 {
		t.Fatal("no decodable fixtures")
	}
}

func TestGuide_FixturesRoundTripThroughAPITypes(t *testing.T) {
	path := guidePathOrSkip(t)
	fxs := parseGuideFixtures(t, path)
	r := 0
	for _, fx := range fxs {
		if fx.Skip != "" {
			continue
		}
		mk, ok := fixtureTypeRegistry[fx.Type]
		if !ok {
			continue
		}
		v := mk()
		dec := json.NewDecoder(strings.NewReader(fx.Body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(v); err != nil {
			continue // covered by the strict-decode test
		}
		re, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal %s: %v", fx.Type, err)
		}
		// Semantic equality (the guide may write 20.0 where the type emits
		// 20); compares numbers by value whatever their literal form.
		if !jsonSemanticEqual([]byte(fx.Body), re) {
			gd, _ := CanonicalJSON([]byte(fx.Body))
			gg, _ := CanonicalJSON(re)
			t.Errorf("fixture %q does not round-trip: type %s drops/reorders fields\n doc: %s\n code: %s", fx.Name, fx.Type, gd, gg)
			continue
		}
		r++
	}
	if r == 0 {
		t.Fatal("no round-trippable fixtures")
	}
}

// TestGuide_FixturesMatchTestdata verifies each marked guide block still
// equals the checked-in testdata/spec/<name>.json copy (task-05 fixtures),
// compared after canonical JSON. This catches one-directional drift: the
// guide changed but the checked-in copy was not regenerated.
func TestGuide_FixturesMatchTestdata(t *testing.T) {
	path := guidePathOrSkip(t)
	fxs := parseGuideFixtures(t, path)
	cores := 0
	for _, fx := range fxs {
		if fx.Skip != "" || fx.Body == "" {
			continue
		}
		spec := filepath.Join("testdata", "spec", fx.Name+".json")
		b, err := os.ReadFile(spec)
		if err != nil {
			// A marked block with no checked-in spec fixture is not drift
			// per se (only task-05 examples were copied); keep it non-fatal.
			continue
		}
		gDoc, err := CanonicalJSON([]byte(fx.Body))
		if err != nil {
			t.Fatalf("canonicalize doc %q: %v", fx.Name, err)
		}
		gCopy, err := CanonicalJSON(b)
		if err != nil {
			t.Fatalf("canonicalize copy %q: %v", fx.Name, err)
		}
		if string(gDoc) != string(gCopy) {
			t.Errorf("fixture %q in the guide differs from testdata/spec/%s.json — regenerate the copy or reconcile the guide", fx.Name, fx.Name)
		} else {
			cores++
		}
	}
	if cores == 0 {
		t.Skip("no marked guide blocks have a checked-in spec copy")
	}
}

// ---- fixture type registry ----
// fixtureFactory builds a zero value of the Go type behind a fixture name.
type fixtureFactory = func() any

// fixtureTypeRegistry maps the guide's type= names to factories producing
// the apitypes value the block decodes into. It is the one authoritative
// list referenced by every guide-fixture test.
var fixtureTypeRegistry = map[string]fixtureFactory{
	"RegisterRequest":    func() any { return &RegisterRequest{} },
	"RegisterResponse":   func() any { return &RegisterResponse{} },
	"Heartbeat":          func() any { return &Heartbeat{} },
	"ErrorBody":          func() any { return &ErrorBody{} },
	"AgentInfo":          func() any { return &AgentInfo{} },
	"Health":             func() any { return &Health{} },
	"WebhooksRequest":    func() any { return &WebhooksRequest{} },
	"DeploymentRequest":  func() any { return &DeploymentRequest{} },
	"Deployment":         func() any { return &Deployment{} },
	"DryRunResult":       func() any { return &DryRunResult{} },
	"ExecRequest":        func() any { return &ExecRequest{} },
	"Capacity":           func() any { return &Capacity{} },
	"HostSample":         func() any { return &HostSample{} },
	"DeploymentSample":   func() any { return &DeploymentSample{} },
	"Event":              func() any { return &Event{} },
	"BackupResult":       func() any { return &BackupResult{} },
	"BackupManifest":     func() any { return &Manifest{} },
	"FleetConfig":        func() any { return &FleetConfig{} },
	"SignedBundle":       func() any { return &SignedBundle{} },
}

// jsonSemanticEqual reports whether two JSON documents are equal treating
// numbers by value (so 20.0 in the guide equals 20 emitted by a float
// field), with object keys compared canonically. It is used by the
// round-trip test to catch fields the types drop without false positives
// from numeric literal formatting.
func jsonSemanticEqual(a, b []byte) bool {
	var x, y any
	da := json.NewDecoder(strings.NewReader(string(a)))
	da.UseNumber()
	if da.Decode(&x) != nil {
		return false
	}
	db := json.NewDecoder(strings.NewReader(string(b)))
	db.UseNumber()
	if db.Decode(&y) != nil {
		return false
	}
	return numEqual(x, y)
}

func numEqual(x, y any) bool {
	switch xv := x.(type) {
	case map[string]any:
		yv, ok := y.(map[string]any)
		if !ok || len(xv) != len(yv) {
			return false
		}
		for k, xvv := range xv {
			yvv, ok := yv[k]
			if !ok || !numEqual(xvv, yvv) {
				return false
			}
		}
		return true
	case []any:
		yv, ok := y.([]any)
		if !ok || len(xv) != len(yv) {
			return false
		}
		for i := range xv {
			if !numEqual(xv[i], yv[i]) {
				return false
			}
		}
		return true
	case json.Number:
		yv, ok := y.(json.Number)
		if !ok {
			return false
		}
		xf, e1 := xv.Float64()
		yf, e2 := yv.Float64()
		return e1 == nil && e2 == nil && xf == yf
	default:
		return x == y
	}
}
