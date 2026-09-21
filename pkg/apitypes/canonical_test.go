// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestCanonicalJSON_KnownAnswers(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		omit    []string
		want    string
		wantErr bool
	}{
		{"sort keys", `{"b":1,"a":2}`, nil, `{"a":2,"b":1}`, false},
		{"nested sort", `{ "b" : [ 3, 1, 2 ], "a" : { "y" : 0, "x" : 1 } }`, nil, `{"a":{"x":1,"y":0},"b":[3,1,2]}`, false},
		{"array order kept", `{"a":[3,1,2]}`, nil, `{"a":[3,1,2]}`, false},
		{"number literal kept", `{"n":1.50}`, nil, `{"n":1.50}`, false},
		{"big number kept", `{"n":10737418240}`, nil, `{"n":10737418240}`, false},
		{"html chars not escaped", `{"s":"<>&"}`, nil, `{"s":"<>&"}`, false},
		{"quotes and backslash", `{"s":"a\"b\\c"}`, nil, `{"s":"a\"b\\c"}`, false},
		{"control char", `{"s":"a\nb"}`, nil, `{"s":"a\u000ab"}`, false},
		{"utf8 kept", `{"s":"héllo"}`, nil, `{"s":"héllo"}`, false},
		{"null and bools", `{"a":null,"b":true,"c":false}`, nil, `{"a":null,"b":true,"c":false}`, false},
		{"omit top key", `{"a":1,"b":2}`, []string{"a"}, `{"b":2}`, false},
		{"omit nested not applied", `{"a":{"b":1},"c":2}`, []string{"b"}, `{"a":{"b":1},"c":2}`, false},
		{"duplicate key", `{"a":1,"a":2}`, nil, "", true},
		{"trailing data", `{} {}`, nil, "", true},
		{"invalid json", `{`, nil, "", true},
		{"empty", ``, nil, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CanonicalJSON([]byte(tc.in), tc.omit...)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("CanonicalJSON(%q) = %s, want error", tc.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("CanonicalJSON(%q): %v", tc.in, err)
			}
			if string(got) != tc.want {
				t.Errorf("CanonicalJSON(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestCanonicalJSON_FleetConfigExample_SignatureFieldRemoved(t *testing.T) {
	fixture := specFixture(t, "fleet_config.json")
	bundle, err := ParseSignedBundle(fixture)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	canon, err := bundle.SigningBytes()
	if err != nil {
		t.Fatalf("signing bytes: %v", err)
	}
	if bytes.Contains(canon, []byte("signature")) {
		t.Errorf("signing bytes still contain signature: %s", canon)
	}
	// The output is canonical: keys sorted at every level, no whitespace.
	var m map[string]any
	if err := json.Unmarshal(canon, &m); err != nil {
		t.Fatalf("signing bytes are not valid JSON: %v", err)
	}
	if _, ok := m["signed_by"]; !ok {
		t.Errorf("signed_by missing from signing bytes")
	}
	if _, ok := m["generation"]; !ok {
		t.Errorf("generation missing from signing bytes")
	}
	// Deterministic: canonicalizing the canonical output is a fixed point.
	again, err := CanonicalJSON(canon)
	if err != nil {
		t.Fatalf("re-canonicalize: %v", err)
	}
	if !bytes.Equal(canon, again) {
		t.Errorf("canonicalization is not a fixed point:\n%s\nvs\n%s", canon, again)
	}
}

func TestCanonicalJSON_ManifestMACInputOmitsMacAndRecipients(t *testing.T) {
	fixture := specFixture(t, "manifest.json")
	var m Manifest
	if err := json.Unmarshal(fixture, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	macBytes, err := m.MACBytes()
	if err != nil {
		t.Fatalf("mac bytes: %v", err)
	}
	for _, key := range []string{"mac", "recipients"} {
		if bytes.Contains(macBytes, []byte(`"`+key+`"`)) {
			t.Errorf("MAC input still contains %q: %s", key, macBytes)
		}
	}
	var m2 map[string]any
	if err := json.Unmarshal(macBytes, &m2); err != nil {
		t.Fatalf("MAC input is not valid JSON: %v", err)
	}
	for _, key := range []string{"v", "backup_id", "deployment_id", "agent_id", "agent_version", "created_at", "consistency", "cipher", "chunk_size", "compression", "parts", "volumes"} {
		if _, ok := m2[key]; !ok {
			t.Errorf("MAC input missing %q", key)
		}
	}
	// Deterministic.
	again, err := m.MACBytes()
	if err != nil {
		t.Fatalf("re-mac: %v", err)
	}
	if !bytes.Equal(macBytes, again) {
		t.Errorf("MAC input is not deterministic")
	}
}

func TestSignedBundle_RawBytesPreserved(t *testing.T) {
	fixture := specFixture(t, "fleet_config.json")
	bundle, err := ParseSignedBundle(fixture)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	// json.Marshal compacts Marshaler output, so the result must equal the
	// compacted input — proving no field was dropped, added or reordered.
	var compact bytes.Buffer
	if err := json.Compact(&compact, fixture); err != nil {
		t.Fatalf("compact fixture: %v", err)
	}
	if !bytes.Equal(out, compact.Bytes()) {
		t.Errorf("parsed bundle re-marshaled differently:\n%s\nvs\n%s", out, compact.Bytes())
	}
	// The semantic content is identical to the input.
	assertJSONEqual(t, fixture, &bundle)
	// A bundle built in memory marshals from its fields.
	built := SignedBundle{
		FleetConfig: FleetConfig{
			Generation: 1,
			CPKeys:     []CPKey{{ID: "k1", Ed25519: "x", Role: "admin"}},
		},
		SignedBy:  "k1",
		Signature: "sig",
	}
	out, err = json.Marshal(built)
	if err != nil {
		t.Fatalf("marshal built: %v", err)
	}
	if !strings.Contains(string(out), `"generation":1`) || !strings.Contains(string(out), `"signature":"sig"`) {
		t.Errorf("built bundle marshaled as %s", out)
	}
}
