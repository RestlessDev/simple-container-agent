// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/config"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
)

func TestToAPIErrorShape(t *testing.T) {
	doc, err := os.ReadFile("testdata/policy/privileged.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Parse(context.Background(), doc, nil, "pol")
	if err != nil {
		t.Fatal(err)
	}
	vs := Check(p, config.Default().Policy())
	var ae *apierr.Error
	if !errors.As(ToAPIError(vs), &ae) || ae.Code != apierr.PolicyViolation {
		t.Fatalf("ToAPIError: got %v", ae)
	}
	if status, ok := apierr.StatusOf(ae.Code); !ok || status != 422 {
		t.Fatalf("status: got %d, want 422", status)
	}
	got, err := json.MarshalIndent(ae, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	testutil.Golden(t, "policy_violation", got)
}

func TestParseErrorsAreInvalidCompose(t *testing.T) {
	_, err := Parse(context.Background(), []byte("services: [\n"), nil, "bad")
	var ae *apierr.Error
	if !errors.As(err, &ae) || ae.Code != apierr.InvalidCompose {
		t.Fatalf("got %v, want invalid_compose", err)
	}
	if _, ok := ae.Details["line"]; !ok {
		t.Fatalf("details %v lack line", ae.Details)
	}
	_, err = Parse(context.Background(), []byte("services: {}\n"), nil, "Bad Name")
	if !errors.As(err, &ae) || ae.Code != apierr.InvalidCompose || ae.Details["name"] != "Bad Name" {
		t.Fatalf("got %v, want invalid_compose with details.name", err)
	}
}
