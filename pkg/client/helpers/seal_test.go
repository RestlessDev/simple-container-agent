// SPDX-License-Identifier: Apache-2.0

package helpers

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/seal"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/client"
)

// agent serves GET /v1/agent with the given encryption key, or an error
// when it is empty.
func agent(t *testing.T, enc string) *client.Client {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if enc == "" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"public_keys":{"enc":"` + enc + `"}}`))
	}))
	t.Cleanup(srv.Close)
	c, err := client.New(client.Options{BaseURL: srv.URL, InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSeal_AgentCanOpen(t *testing.T) {
	pub, priv, err := seal.GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const aad, value = "secret/app-1/db_password", "hunter2"
	direct, err := SealValue(pub, aad, []byte(value), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fetched, err := SealForAgent(context.Background(), agent(t, base64.RawURLEncoding.EncodeToString(pub)), aad, []byte(value), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, sv := range map[string]apitypes.SealedValue{"SealValue": direct, "SealForAgent": fetched} {
		got, err := seal.Open(priv, sv, []byte(aad))
		if err != nil || string(got) != value {
			t.Errorf("%s: opened %q, %v", name, got, err)
		}
		if _, err := seal.Open(priv, sv, []byte("secret/app-2/db_password")); err == nil {
			t.Errorf("%s: opened for another deployment", name)
		}
	}
}

func TestSealForAgent_Errors(t *testing.T) {
	for name, enc := range map[string]string{"agent fails": "", "bad encoding": "%%", "bad key": "AAAA"} {
		if _, err := SealForAgent(context.Background(), agent(t, enc), "aad", nil, rand.Reader); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestVerifyFleetConfig_BadEncoding(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	if _, err := VerifyFleetConfig(apitypes.SignedBundle{Signature: "%"}, pub); err == nil {
		t.Fatal("a signature that is not base64url was accepted")
	}
}
