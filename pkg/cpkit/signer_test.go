// SPDX-License-Identifier: Apache-2.0

package cpkit

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/client/helpers"
)

func TestSignFleetConfig_RoundTrip(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	cfg := apitypes.FleetConfig{
		Generation: 1,
		Overlay:    apitypes.Overlay{CIDR: "10.77.0.0/16"},
		CPKeys:     []apitypes.CPKey{{ID: "cp1", Ed25519: "k", Role: "admin"}},
	}
	sb, err := SignFleetConfig(cfg, "cp1", priv)
	if err != nil {
		t.Fatal(err)
	}
	if sb.SignedBy != "cp1" {
		t.Errorf("signed_by = %q, want cp1", sb.SignedBy)
	}
	if sb.Signature == "" {
		t.Error("signature is empty")
	}
	if _, err := base64.RawURLEncoding.DecodeString(sb.Signature); err != nil {
		t.Errorf("signature not base64url: %v", err)
	}
	// Verify with the shared helper.
	if _, err := helpers.VerifyFleetConfig(sb, pub); err != nil {
		t.Errorf("verify: %v", err)
	}
	// Wrong key fails.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := helpers.VerifyFleetConfig(sb, otherPub); err == nil {
		t.Error("verify with wrong key should fail")
	}
}

func TestSignFleetConfig_CanonicalIsStable(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	cfg := apitypes.FleetConfig{
		Generation: 1,
		Overlay:    apitypes.Overlay{CIDR: "10.77.0.0/16"},
		CPKeys:     []apitypes.CPKey{{ID: "cp1", Ed25519: "k", Role: "admin"}},
	}
	sb1, _ := SignFleetConfig(cfg, "cp1", priv)
	sb2, _ := SignFleetConfig(cfg, "cp1", priv)
	if sb1.Signature != sb2.Signature {
		t.Error("signing the same config twice produced different signatures")
	}
}
