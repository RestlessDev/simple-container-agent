// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"encoding/json"
	"testing"
)

// TestGroups_NilVersusEmptyRoundTrip pins the three-way distinction:
// absent (nil) marshals to nothing, empty [] marshals to [], and a value
// marshals to that value; all three round-trip.
func TestGroups_NilVersusEmptyRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		g    *[]string
		want string
	}{
		{"nil", nil, `{"container_port":80,"protocol":"tcp","kind":"http"}`},
		{"empty", &[]string{}, `{"container_port":80,"protocol":"tcp","kind":"http","groups":[]}`},
		{"value", &[]string{"default"}, `{"container_port":80,"protocol":"tcp","kind":"http","groups":["default"]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := PortSpec{ContainerPort: 80, Protocol: "tcp", Kind: "http", Groups: tc.g}
			b, err := json.Marshal(p)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if string(b) != tc.want {
				t.Errorf("marshal = %s, want %s", b, tc.want)
			}
			var back PortSpec
			if err := json.Unmarshal(b, &back); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if tc.g == nil {
				if back.Groups != nil {
					t.Errorf("nil did not round-trip: %v", back.Groups)
				}
			} else if back.Groups == nil || len(*back.Groups) != len(*tc.g) {
				t.Errorf("groups did not round-trip: %v", back.Groups)
			}
		})
	}
}

// TestPointers_AbsentVersusZero pins that absent and explicit-zero are
// distinct for the pointer fields that carry them.
func TestPointers_AbsentVersusZero(t *testing.T) {
	absent := `{"deployment_id":"app-1","compose":"x"}`
	var a DeploymentRequest
	if err := json.Unmarshal([]byte(absent), &a); err != nil {
		t.Fatalf("unmarshal absent: %v", err)
	}
	if a.Start != nil {
		t.Errorf("absent start decoded as %v", *a.Start)
	}
	explicit := `{"deployment_id":"app-1","compose":"x","start":false}`
	var e DeploymentRequest
	if err := json.Unmarshal([]byte(explicit), &e); err != nil {
		t.Fatalf("unmarshal explicit: %v", err)
	}
	if e.Start == nil || *e.Start {
		t.Errorf("explicit false decoded as %v", e.Start)
	}
	// Resources: absent vs zero.
	var r DeploymentRequest
	if err := json.Unmarshal([]byte(`{"deployment_id":"app-1","compose":"x","resources":{}}`), &r); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if r.Resources == nil {
		t.Fatal("empty resources object decoded as nil")
	}
	if r.Resources.MemoryBytes != nil {
		t.Errorf("absent memory_bytes decoded as %v", *r.Resources.MemoryBytes)
	}
}
