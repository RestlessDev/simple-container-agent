// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
)

func TestCanonical_StableAcrossFieldOrderInInput(t *testing.T) {
	env := newTestEnv(t)
	raw := env.bundle(nil)
	// Re-marshal the same bundle with the top-level keys in a different
	// order (generation moved to the end).
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	gen := m["generation"]
	delete(m, "generation")
	reordered, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	reordered = append(reordered[:len(reordered)-1], []byte(`,"generation":`+jsonNumber(gen)+`}`)...)
	c1, err := Canonical(parse(t, raw))
	if err != nil {
		t.Fatal(err)
	}
	c2, err := Canonical(parse(t, reordered))
	if err != nil {
		t.Fatal(err)
	}
	if string(c1) != string(c2) {
		t.Fatalf("canonical differs across field order:\n%s\nvs\n%s", c1, c2)
	}
}

func jsonNumber(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestCanonical_RemovesSignatureKeepsSignedBy(t *testing.T) {
	env := newTestEnv(t)
	raw := env.bundle(nil)
	b := parse(t, raw)
	canon, err := Canonical(b)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(canon), "signature") {
		t.Fatalf("canonical contains the signature field:\n%s", canon)
	}
	if !strings.Contains(string(canon), `"signed_by":"k1"`) {
		t.Fatalf("canonical lost signed_by:\n%s", canon)
	}
}

func TestCanonical_NoInsignificantWhitespace(t *testing.T) {
	env := newTestEnv(t)
	canon, err := Canonical(parse(t, env.bundle(nil)))
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(string(canon), " \t\n\r") {
		t.Fatalf("canonical has whitespace:\n%s", canon)
	}
}

func TestCanonical_UTF8NotEscaped(t *testing.T) {
	env := newTestEnv(t)
	raw := env.bundle(map[string]any{"webhook_url": "https://cp.example.com/ünïcode"})
	canon, err := Canonical(parse(t, raw))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(canon), `\u00fc`) {
		t.Fatalf("canonical escaped UTF-8:\n%s", canon)
	}
	if !strings.Contains(string(canon), "ünïcode") {
		t.Fatalf("canonical lost UTF-8:\n%s", canon)
	}
}

func TestCanonical_ArraysInGivenOrder(t *testing.T) {
	env := newTestEnv(t)
	raw := env.bundle(map[string]any{
		"cp_keys": []any{
			map[string]any{"id": "z", "ed25519": base64.StdEncoding.EncodeToString(mustKey(env.keys, "k1").Pub), "role": "admin"},
			map[string]any{"id": "a", "ed25519": base64.StdEncoding.EncodeToString(mustKey(env.keys, "k1").Pub), "role": "admin"},
		},
	})
	canon, err := Canonical(parse(t, raw))
	if err != nil {
		t.Fatal(err)
	}
	// The array order is significant: z must come before a.
	zi := strings.Index(string(canon), `"id":"z"`)
	ai := strings.Index(string(canon), `"id":"a"`)
	if zi < 0 || ai < 0 || zi > ai {
		t.Fatalf("array order not preserved:\n%s", canon)
	}
}

func TestCanonical_UnknownFieldsSurvive(t *testing.T) {
	env := newTestEnv(t)
	raw := env.bundle(map[string]any{"future_field": map[string]any{"nested": 1}})
	b := parse(t, raw)
	canon, err := Canonical(b)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(canon), `"future_field":{"nested":1}`) {
		t.Fatalf("unknown field lost:\n%s", canon)
	}
}

// TestCanonical_KnownAnswerVector consumes the independently generated
// vector (testdata/gen_vector.py, cryptography library): the Go
// canonicalization must reproduce the Python canonical bytes exactly,
// and the Go verification must accept the Python signature.
func TestCanonical_KnownAnswerVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/canonical_vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Bundle       map[string]any `json:"bundle"`
		Canonical    string         `json:"canonical"`
		SignatureB64 string         `json:"signature_b64url"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	bundleJSON, err := json.Marshal(vector.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	b := parse(t, bundleJSON)
	canon, err := Canonical(b)
	if err != nil {
		t.Fatal(err)
	}
	if string(canon) != vector.Canonical {
		t.Fatalf("canonical mismatch:\nGo:     %s\nPython: %s", canon, vector.Canonical)
	}
	// The Python signature must verify against the Go canonical bytes.
	b.Signature = vector.SignatureB64
	if err := Verify(b, envKeysFromVector(t, vector.Bundle)); err != nil {
		t.Fatalf("python signature does not verify: %v", err)
	}
}

// envKeysFromVector builds a KeySet from the vector's cp_keys.
func envKeysFromVector(t *testing.T, bundle map[string]any) *sign.KeySet {
	t.Helper()
	var keys []sign.PinnedKey
	cpKeys, _ := bundle["cp_keys"].([]any)
	for _, k := range cpKeys {
		km := k.(map[string]any)
		pub, err := base64.StdEncoding.DecodeString(km["ed25519"].(string))
		if err != nil {
			t.Fatal(err)
		}
		role, err := sign.ParseRole(km["role"].(string))
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, sign.PinnedKey{ID: km["id"].(string), Pub: pub, Role: role})
	}
	return sign.NewKeySet(keys...)
}
