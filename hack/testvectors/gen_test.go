// SPDX-License-Identifier: Apache-2.0

package testvectors

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/fleet"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func vectorsDir(t *testing.T) string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "docs", "spec", "testvectors")
}

// TestVectorsUpToDate fails when docs/spec/testvectors drifts from what
// the agent's crypto code produces. Regenerate with
// `SCA_WRITE_VECTORS=1 go test ./hack/testvectors`.
func TestVectorsUpToDate(t *testing.T) {
	files, err := Files()
	if err != nil {
		t.Fatal(err)
	}
	dir := vectorsDir(t)
	if os.Getenv("SCA_WRITE_VECTORS") == "1" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, raw := range files {
			if err := os.WriteFile(filepath.Join(dir, name), raw, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, want := range files {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("%s: %v (regenerate with SCA_WRITE_VECTORS=1 go test ./hack/testvectors)", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s is stale: regenerate with SCA_WRITE_VECTORS=1 go test ./hack/testvectors", name)
		}
	}
}

// The guide's §7.2 worked example must be the first signing vector.
func TestSigningVectorMatchesGuide(t *testing.T) {
	files, err := Files()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(files["signing.json"], []byte("JpNB-aqKlYn_Ws_8Uo8Mfz8j2LS-siKCTk_5ZxDQ8AUFfUVkpGfC6lcV_cghM56B0LwQ1-DOQUnAc35Sl6j-AA")) {
		t.Fatal("signing vectors do not reproduce the guide §7.2 signature")
	}
}

// The published fleet-config vector must verify through the agent's own
// verifier (fleet.Verify over the raw bytes).
func TestFleetVectorVerifiesWithAgent(t *testing.T) {
	files, err := Files()
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Pub    string          `json:"ed25519_public_key_b64"`
		Bundle json.RawMessage `json:"signed_bundle"`
	}
	if err := json.Unmarshal(files["fleet_config.json"], &v); err != nil {
		t.Fatal(err)
	}
	b, err := apitypes.ParseSignedBundle(v.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := base64.StdEncoding.DecodeString(v.Pub)
	keys := sign.NewKeySet(sign.PinnedKey{ID: "k1", Pub: ed25519.PublicKey(pub), Role: sign.RoleAdmin})
	if err := fleet.Verify(b, keys); err != nil {
		t.Fatalf("agent rejects the published fleet vector: %v", err)
	}
}
