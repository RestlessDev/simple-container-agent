// SPDX-License-Identifier: Apache-2.0

package apierr

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCodes_MatchAPIContractList(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "contract_codes.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	type pair struct {
		code   string
		status int
	}
	var filePairs []pair
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatalf("bad line in contract_codes.txt: %q", line)
		}
		var status int
		if _, err := fmt.Sscanf(fields[1], "%d", &status); err != nil {
			t.Fatalf("bad status in line %q: %v", line, err)
		}
		filePairs = append(filePairs, pair{fields[0], status})
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}

	if len(AllCodes) != 27 {
		t.Fatalf("len(AllCodes) = %d, want 27", len(AllCodes))
	}
	if len(filePairs) != 27 {
		t.Fatalf("contract_codes.txt has %d entries, want 27", len(filePairs))
	}

	// Every constant in AllCodes appears in the file with the same status.
	for _, code := range AllCodes {
		status, ok := StatusOf(code)
		if !ok {
			t.Fatalf("StatusOf(%q) = false, want true", code)
		}
		found := false
		for _, p := range filePairs {
			if p.code == code {
				found = true
				if p.status != status {
					t.Fatalf("code %q: file status %d, StatusOf %d", code, p.status, status)
				}
			}
		}
		if !found {
			t.Fatalf("code %q missing from contract_codes.txt", code)
		}
	}

	// Every file line has a constant (exact set equality).
	for _, p := range filePairs {
		if _, ok := StatusOf(p.code); !ok {
			t.Fatalf("code %q in contract_codes.txt has no constant", p.code)
		}
	}
}

func TestCodes_NoSupersededNames(t *testing.T) {
	for _, name := range []string{
		"capacity_memory", "capacity_cpu", "capacity_disk", "capacity_ports",
		"capacity_deployments", "capacity_unbounded", "hook_service_unknown",
	} {
		if _, ok := StatusOf(name); ok {
			t.Fatalf("superseded code %q is still known", name)
		}
	}
}

func TestNewCode_UsesCanonicalStatus(t *testing.T) {
	for _, code := range AllCodes {
		want, _ := StatusOf(code)
		if got := NewCode(code, "m").Status; got != want {
			t.Fatalf("NewCode(%q).Status = %d, want %d", code, got, want)
		}
	}
}

func TestNewCode_UnknownCodePanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("NewCode with unknown code did not panic")
		}
	}()
	_ = NewCode("not_a_real_code", "m")
}

func TestUnauthorizedReasons_OnlyThree(t *testing.T) {
	for _, reason := range []string{ReasonSignature, ReasonStale, ReasonReplayed} {
		e := NewCode(Unauthorized, "m").WithDetails("reason", reason)
		if err := e.ValidateDetails(); err != nil {
			t.Fatalf("ValidateDetails(%q) = %v, want nil", reason, err)
		}
	}
	e := NewCode(Unauthorized, "m").WithDetails("reason", "something_else")
	if err := e.ValidateDetails(); err == nil {
		t.Fatal("ValidateDetails accepted a non-canonical reason")
	}
}

func TestFrom_PassesThroughAPIError(t *testing.T) {
	orig := NewCode(NotFound, "no such deployment")
	got := From(orig)
	if got != orig {
		t.Fatalf("From returned a different error: %v", got)
	}
}

func TestFrom_WrapsUnknownAsInternal(t *testing.T) {
	orig := errors.New("disk exploded: /dev/sda1")
	got := From(orig)
	if got.Code != Internal || got.Status != 500 {
		t.Fatalf("From = %+v, want internal/500", got)
	}
	if strings.Contains(got.Message, "disk exploded") {
		t.Fatalf("internal message leaked original error text: %q", got.Message)
	}
	if !errors.Is(got, orig) {
		t.Fatal("From result should unwrap to the original error")
	}
}

func TestError_JSONShape(t *testing.T) {
	e := NewCode(NotFound, "no such deployment")
	body, ok := e.Body().(map[string]any)
	if !ok {
		t.Fatalf("Body() = %T, want map", e.Body())
	}
	inner, ok := body["error"].(map[string]any)
	if !ok {
		t.Fatalf("Body()[\"error\"] = %T, want map", body["error"])
	}
	if inner["code"] != "not_found" || inner["message"] != "no such deployment" {
		t.Fatalf("inner = %v", inner)
	}
	if _, has := inner["details"]; has {
		t.Fatalf("details should be omitted when empty: %v", inner)
	}

	e2 := NewCode(Unauthorized, "bad signature").WithDetails("reason", ReasonSignature)
	inner2 := e2.Body().(map[string]any)["error"].(map[string]any)
	details, ok := inner2["details"].(map[string]any)
	if !ok || details["reason"] != ReasonSignature {
		t.Fatalf("details = %v, want reason=%s", inner2["details"], ReasonSignature)
	}
}

func TestStatus_DefaultsTo500(t *testing.T) {
	if got := Status(errors.New("boom")); got != 500 {
		t.Fatalf("Status(plain error) = %d, want 500", got)
	}
	if got := Status(NewCode(NotFound, "x")); got != 404 {
		t.Fatalf("Status(apierr) = %d, want 404", got)
	}
}
