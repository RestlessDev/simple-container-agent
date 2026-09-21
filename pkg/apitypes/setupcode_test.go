// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSpecExample_SetupCode_DecodesToGuideValues(t *testing.T) {
	raw := strings.TrimSpace(string(specFixture(t, "setup_code.txt")))
	c, err := DecodeSetupCode(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if c.URL != "https://cp.example.com" {
		t.Errorf("URL = %q, want https://cp.example.com", c.URL)
	}
	if c.Token != "abc123..." {
		t.Errorf("Token = %q, want abc123...", c.Token)
	}
	if c.Pin != "sha256:..." {
		t.Errorf("Pin = %q, want sha256:...", c.Pin)
	}
	if c.Labels["pool"] != "default" {
		t.Errorf("Labels = %v, want pool=default", c.Labels)
	}
	// The guide's example token/pin are placeholders, so Validate must fail.
	if err := c.Validate(); err == nil {
		t.Fatal("Validate() on the guide's placeholder example must fail")
	}
}

func TestSetupCode_RoundTripAndPrefix(t *testing.T) {
	// #nosec G101 -- fake setup-code values for a round-trip test.
	c := SetupCode{
		URL:        "https://cp.example.com",
		Token:      "iZfsmj2h5EeSuTb5uv_WdCYpANWvi_3qsjUS0Rdm3gk",
		Pin:        "sha256:01ce8340469c784d6b3aa0a2e59647f213805173b4c31a2f7757655435b66320",
		Labels:     map[string]string{"pool": "default"},
		MinVersion: "0.1.0",
	}
	s, err := EncodeSetupCode(c)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if !strings.HasPrefix(s, "sca1.") {
		t.Errorf("encoded code %q does not start with sca1.", s)
	}
	if strings.ContainsAny(s, "=") {
		t.Errorf("encoded code %q contains padding", s)
	}
	back, err := DecodeSetupCode(s)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if back.URL != c.URL || back.Token != c.Token || back.Pin != c.Pin ||
		back.MinVersion != c.MinVersion || back.Labels["pool"] != "default" {
		t.Errorf("round trip mismatch: %+v vs %+v", back, c)
	}
	if err := back.Validate(); err != nil {
		t.Errorf("validate: %v", err)
	}
}

func TestSetupCode_ShortKeys(t *testing.T) {
	// #nosec G101 -- fake setup-code values for a shape test.
	c := SetupCode{URL: "https://cp.example.com", Token: "iZfsmj2h5EeSuTb5uv_WdCYpANWvi_3qsjUS0Rdm3gk"}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, k := range []string{"u", "t"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing key %q in %s", k, b)
		}
	}
	for _, k := range []string{"p", "l", "v"} {
		if _, ok := m[k]; ok {
			t.Errorf("absent optional key %q present in %s", k, b)
		}
	}
	if len(m) != 2 {
		t.Errorf("keys = %v, want exactly u,t", m)
	}
}

func TestDecodeSetupCode_Rejects(t *testing.T) {
	// #nosec G101 -- fake setup-code values for a rejection test.
	valid := SetupCode{URL: "https://cp.example.com", Token: "iZfsmj2h5EeSuTb5uv_WdCYpANWvi_3qsjUS0Rdm3gk"}
	good, err := EncodeSetupCode(valid)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	cases := map[string]string{
		"no prefix":      strings.TrimPrefix(good, "sca1."),
		"wrong prefix":   "sca2." + strings.TrimPrefix(good, "sca1."),
		"padded base64":  good + "=",
		"invalid base64": "sca1.!!!not-base64!!!",
		"non-JSON":       "sca1." + base64url("not json"),
		"missing u":      "sca1." + base64url(`{"t":"iZfsmj2h5EeSuTb5uv_WdCYpANWvi_3qsjUS0Rdm3gk"}`),
		"missing t":      "sca1." + base64url(`{"u":"https://cp.example.com"}`),
		"empty":          "",
	}
	for name, s := range cases {
		if _, err := DecodeSetupCode(s); err == nil {
			t.Errorf("%s: DecodeSetupCode(%q) succeeded, want error", name, s)
		}
	}
}

func base64url(s string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var sb strings.Builder
	for i := 0; i < len(s); i += 3 {
		var chunk [3]byte
		n := copy(chunk[:], s[i:])
		sb.WriteByte(alphabet[chunk[0]>>2])
		sb.WriteByte(alphabet[(chunk[0]&0x03)<<4|chunk[1]>>4])
		if n > 1 {
			sb.WriteByte(alphabet[(chunk[1]&0x0f)<<2|chunk[2]>>6])
		}
		if n > 2 {
			sb.WriteByte(alphabet[chunk[2]&0x3f])
		}
	}
	return sb.String()
}
