// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
)

func TestVerify_ValidBundle(t *testing.T) {
	env := newTestEnv(t)
	if err := Verify(parse(t, env.bundle(nil)), env.keys); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestVerify_UnknownSigner(t *testing.T) {
	env := newTestEnv(t)
	raw := env.bundle(nil)
	b := parse(t, raw)
	b.SignedBy = "nope"
	if err := Verify(b, env.keys); err == nil {
		t.Fatal("Verify accepted an unknown signer")
	} else {
		var uk *unknownKeyError
		if !errors.As(err, &uk) {
			t.Fatalf("error = %v, want unknownKeyError", err)
		}
	}
}

func TestVerify_ReadOnlyKeyCannotSign(t *testing.T) {
	env := newTestEnv(t)
	raw := env.bundle(nil)
	b := parse(t, raw)
	// Re-sign with the read-only key's private key.
	if err := Sign(&b, env.monPriv, "mon"); err != nil {
		t.Fatal(err)
	}
	if err := Verify(b, env.keys); err == nil {
		t.Fatal("Verify accepted a read-only signer")
	}
}

func TestVerify_TamperedBundle(t *testing.T) {
	env := newTestEnv(t)
	raw := env.bundle(nil)
	// Tamper with the raw bytes (the canonical is raw-preserving).
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["generation"] = 43
	tampered, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(parse(t, tampered), env.keys); err == nil {
		t.Fatal("Verify accepted a tampered bundle")
	}
}

func TestVerify_NoSignature(t *testing.T) {
	env := newTestEnv(t)
	b := parse(t, env.bundleRaw(nil))
	if err := Verify(b, env.keys); !errors.Is(err, ErrNoSignature) {
		t.Fatalf("error = %v, want ErrNoSignature", err)
	}
}

func TestVerify_BadBase64Signature(t *testing.T) {
	env := newTestEnv(t)
	b := parse(t, env.bundle(nil))
	b.Signature = "!!!not-base64!!!"
	if err := Verify(b, env.keys); err == nil {
		t.Fatal("Verify accepted a non-base64 signature")
	}
}

func TestVerify_WrongLengthSignature(t *testing.T) {
	env := newTestEnv(t)
	b := parse(t, env.bundle(nil))
	b.Signature = base64.RawURLEncoding.EncodeToString([]byte("short"))
	if err := Verify(b, env.keys); err == nil {
		t.Fatal("Verify accepted a short signature")
	}
}

func TestVerify_KeyRotationRemovesOldKey(t *testing.T) {
	env := newTestEnv(t)
	_, k2Priv, _ := ed25519.GenerateKey(rand.Reader)
	k2Pub := k2Priv.Public().(ed25519.PublicKey)
	// Step 1: a bundle signed by k1 adds k2 (rail 9: the signer stays).
	raw1 := env.bundle(map[string]any{
		"cp_keys": []any{
			map[string]any{"id": "k1", "ed25519": base64.StdEncoding.EncodeToString(mustKey(env.keys, "k1").Pub), "role": "admin"},
			map[string]any{"id": "k2", "ed25519": base64.StdEncoding.EncodeToString(k2Pub), "role": "admin"},
		},
	})
	if _, _, err := env.m.Apply(context.Background(), raw1, "push"); err != nil {
		t.Fatalf("Apply step 1: %v", err)
	}
	// Step 2: a bundle signed by k2 removes k1.
	raw2 := env.bundleRaw(map[string]any{
		"generation": 43,
		"signed_by":  "k2",
		"cp_keys": []any{
			map[string]any{"id": "k2", "ed25519": base64.StdEncoding.EncodeToString(k2Pub), "role": "admin"},
		},
	})
	b2 := parse(t, raw2)
	if err := Sign(&b2, k2Priv, "k2"); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw2, &m); err != nil {
		t.Fatal(err)
	}
	m["signature"] = b2.Signature
	raw2signed, _ := json.Marshal(m)
	if _, _, err := env.m.Apply(context.Background(), raw2signed, "push"); err != nil {
		t.Fatalf("Apply step 2: %v", err)
	}
	// k1 is gone from the KeySet; a k1-signed bundle is now rejected.
	if _, ok := env.keys.Lookup("k1"); ok {
		t.Fatal("k1 still in the KeySet after rotation")
	}
	if _, ok := env.keys.Lookup("k2"); !ok {
		t.Fatal("k2 missing from the KeySet after rotation")
	}
	// A new bundle signed by k2 verifies.
	b := parse(t, raw2signed)
	b.Generation = 44
	if err := Sign(&b, k2Priv, "k2"); err != nil {
		t.Fatal(err)
	}
	if err := Verify(b, env.keys); err != nil {
		t.Fatalf("k2-signed bundle rejected: %v", err)
	}
}

var _ = sign.RoleAdmin
