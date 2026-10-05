// SPDX-License-Identifier: Apache-2.0

package helpers

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// TestNewSetupCode_RoundTrip verifies a setup code encodes and decodes.
func TestNewSetupCode_RoundTrip(t *testing.T) {
	token := make([]byte, 32)
	_, _ = rand.Read(token)
	tokenStr := base64.RawURLEncoding.EncodeToString(token)
	code, err := NewSetupCode("https://cp.example.com", []byte(tokenStr), "sha256:"+repeat("ab", 32), map[string]string{"env": "prod"}, "v0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	dec, err := apitypes.DecodeSetupCode(code)
	if err != nil {
		t.Fatal(err)
	}
	if dec.URL != "https://cp.example.com" {
		t.Fatalf("url = %q", dec.URL)
	}
	if dec.Token != tokenStr {
		t.Fatalf("token mismatch: got %q want %q", dec.Token, tokenStr)
	}
	if dec.Labels["env"] != "prod" {
		t.Fatalf("labels = %v", dec.Labels)
	}
	if dec.MinVersion != "v0.1.0" {
		t.Fatalf("min version = %q", dec.MinVersion)
	}
}

// TestNewSetupCode_ShortToken verifies a short token is rejected.
func TestNewSetupCode_ShortToken(t *testing.T) {
	if _, err := NewSetupCode("https://cp", make([]byte, 16), "", nil, ""); err == nil {
		t.Fatal("expected error for short token")
	}
}

// TestSignFleetConfig_RoundTrip verifies signing and verification.
func TestSignFleetConfig_RoundTrip(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	b := apitypes.FleetConfig{Generation: 7}
	sb, err := SignFleetConfig(b, "cp-key", priv)
	if err != nil {
		t.Fatal(err)
	}
	canon, err := VerifyFleetConfig(sb, pub)
	if err != nil {
		t.Fatal(err)
	}
	if len(canon) == 0 {
		t.Fatal("expected canonical bytes")
	}
}

// TestVerifyFleetConfig_BadSignature verifies a tampered signature fails.
func TestVerifyFleetConfig_BadSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, otherPriv, _ := ed25519.GenerateKey(nil)
	_, _ = SignFleetConfig(apitypes.FleetConfig{Generation: 1}, "cp-key", priv)
	// Sign with a different key.
	sb2, err := SignFleetConfig(apitypes.FleetConfig{Generation: 1}, "cp-key", otherPriv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFleetConfig(sb2, pub); err == nil {
		t.Fatal("expected verification failure")
	}
}

func repeat(s string, n int) string {
	out := ""
	for i := 0; i < n; i++ {
		out += s
	}
	return out
}
