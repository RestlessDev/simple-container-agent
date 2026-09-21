// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"strings"
	"testing"
)

func TestDeploymentRequest_RejectsSupersededNames(t *testing.T) {
	base := `{"deployment_id":"app-1","compose":"services:\n  web:\n    image: nginx\n"}`
	cases := map[string]string{
		"id":                 `{"id":"app-1","compose":"x"}`,
		"sealed_secrets":     `{"deployment_id":"app-1","compose":"x","sealed_secrets":{"sealed":{}}}`,
		"post_deploy object": `{"deployment_id":"app-1","compose":"x","post_deploy":{"web":"x"}}`,
		"timeout_sec":        `{"deployment_id":"app-1","compose":"x","post_deploy":[{"service":"web","script":"x","timeout_sec":5}]}`,
		"on_failure fail":    `{"deployment_id":"app-1","compose":"x","post_deploy":[{"service":"web","script":"x","on_failure":"fail"}]}`,
		"on_failure warn":    `{"deployment_id":"app-1","compose":"x","post_deploy":[{"service":"web","script":"x","on_failure":"warn"}]}`,
		"run always":         `{"deployment_id":"app-1","compose":"x","post_deploy":[{"service":"web","script":"x","run":"always"}]}`,
		"egress all":         `{"deployment_id":"app-1","compose":"x","network":{"egress":"all"}}`,
	}
	for name, body := range cases {
		var req DeploymentRequest
		err := Decode(strings.NewReader(body), &req)
		if err == nil {
			err = req.Validate()
		}
		if err == nil {
			t.Errorf("%s: %s accepted, want strict-decode or Validate error", name, body)
		}
	}
	// Sanity: the base body itself is fine.
	var req DeploymentRequest
	if err := Decode(strings.NewReader(base), &req); err != nil {
		t.Fatalf("base body rejected: %v", err)
	}
}

func TestDecode_RejectsUnknownFields(t *testing.T) {
	body := `{"deployment_id":"app-1","compose":"x","bogus_field":1}`
	var req DeploymentRequest
	err := Decode(strings.NewReader(body), &req)
	if err == nil {
		t.Fatal("unknown field accepted")
	}
	if !strings.Contains(err.Error(), "bogus_field") {
		t.Errorf("error %q does not name the offending field", err)
	}
}

func TestDecode_RejectsTrailingData(t *testing.T) {
	body := `{"deployment_id":"app-1","compose":"x"} {"extra":true}`
	var req DeploymentRequest
	if err := Decode(strings.NewReader(body), &req); err == nil {
		t.Fatal("trailing data accepted")
	}
}

func TestDecode_RejectsOversize(t *testing.T) {
	// 4 MiB + 1 byte of padding inside a JSON string.
	body := `{"deployment_id":"app-1","compose":"` + strings.Repeat("a", 4<<20) + `"}`
	var req DeploymentRequest
	if err := Decode(strings.NewReader(body), &req); err == nil {
		t.Fatal("oversize body accepted")
	}
}

func TestDecode_EmptyBodyIsError(t *testing.T) {
	var req DeploymentRequest
	if err := Decode(strings.NewReader(""), &req); err == nil {
		t.Fatal("empty body accepted")
	}
	if err := Decode(strings.NewReader("   \n"), &req); err == nil {
		t.Fatal("whitespace-only body accepted")
	}
}

func TestDecodeLenient_IgnoresUnknownFields(t *testing.T) {
	body := `{"deployment_id":"app-1","state":"running","future_field":{"x":1}}`
	var dep Deployment
	if err := DecodeLenient(strings.NewReader(body), &dep); err != nil {
		t.Fatalf("lenient decode: %v", err)
	}
	if dep.DeploymentID != "app-1" || dep.State != "running" {
		t.Errorf("decoded %+v", dep)
	}
	// Trailing data is still rejected.
	if err := DecodeLenient(strings.NewReader(body+" {}"), &dep); err == nil {
		t.Fatal("trailing data accepted by lenient decode")
	}
}

func TestDecode_RejectsUnknownFieldsNested(t *testing.T) {
	body := `{"deployment_id":"app-1","compose":"x","services":{"web":{"bogus":1}}}`
	var req DeploymentRequest
	err := Decode(strings.NewReader(body), &req)
	if err == nil {
		t.Fatal("nested unknown field accepted")
	}
	if !strings.Contains(err.Error(), "bogus") {
		t.Errorf("error %q does not name the offending field", err)
	}
}
