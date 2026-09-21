// SPDX-License-Identifier: Apache-2.0

package seal

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

type rfc9180Vector struct {
	SkRmHex string `json:"skRm_hex"`
	PkRmHex string `json:"pkRm_hex"`
	SkEmHex string `json:"skEm_hex"`
	PkEmHex string `json:"pkEm_hex"`
	InfoHex string `json:"info_hex"`
	EncHex  string `json:"enc_hex"`
	PtHex   string `json:"pt_hex"`
	AadHex  string `json:"aad_hex"`
	CtHex   string `json:"ct_hex"`
}

func loadRFC9180Vector(t *testing.T) rfc9180Vector {
	t.Helper()
	// #nosec G304 -- fixed fixture filename.
	b, err := os.ReadFile(filepath.Join("testdata", "rfc9180_a2.json"))
	if err != nil {
		t.Fatalf("read rfc9180_a2.json: %v", err)
	}
	var v rfc9180Vector
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("parse rfc9180_a2.json: %v", err)
	}
	return v
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	return b
}

// TestOpen_RFC9180KnownAnswer proves the underlying primitive is the
// standard RFC 9180 one: the Appendix A.2.1 vector (DHKEM(X25519,
// HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305, base mode) must decrypt
// through the internal openWithInfo (the vector's info differs from ours).
func TestOpen_RFC9180KnownAnswer(t *testing.T) {
	v := loadRFC9180Vector(t)
	pt, err := openWithInfo(
		mustHex(t, v.SkRmHex),
		mustHex(t, v.EncHex),
		mustHex(t, v.CtHex),
		mustHex(t, v.InfoHex),
		mustHex(t, v.AadHex),
	)
	if err != nil {
		t.Fatalf("openWithInfo: %v", err)
	}
	if want := mustHex(t, v.PtHex); !bytes.Equal(pt, want) {
		t.Fatalf("plaintext mismatch:\n got %x\nwant %x", pt, want)
	}
	if enc := mustHex(t, v.EncHex); !bytes.Equal(enc, mustHex(t, v.PkEmHex)) {
		t.Fatalf("enc must equal pkEm")
	}
}

func TestSealOpen_RoundTrip(t *testing.T) {
	pub, priv, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pt := []byte(`{"PASSWORD":"hunter2"}`)
	aad := AADEnvSecret("app-7f3a9c")
	sv, err := Seal(pub, pt, aad, rand.Reader)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	got, err := Open(priv, sv, aad)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("round-trip mismatch: got %q want %q", got, pt)
	}
}

func TestOpen_WrongAAD(t *testing.T) {
	pub, priv, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	sv, err := Seal(pub, []byte("secret"), AADEnvSecret("app-7f3a9c"), rand.Reader)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if _, err := Open(priv, sv, AADEnvSecret("app-7f3a9c-other")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("Open with wrong AAD: got %v, want ErrDecrypt", err)
	}
}

func TestOpen_WrongKey(t *testing.T) {
	pub, _, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	_, otherPriv, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	sv, err := Seal(pub, []byte("secret"), AADEnvSecret("app-7f3a9c"), rand.Reader)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if _, err := Open(otherPriv, sv, AADEnvSecret("app-7f3a9c")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("Open with wrong key: got %v, want ErrDecrypt", err)
	}
}

func TestOpen_TamperedCiphertextAndEnc(t *testing.T) {
	pub, priv, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	aad := AADEnvSecret("app-7f3a9c")
	sv, err := Seal(pub, []byte("secret"), aad, rand.Reader)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	ct, err := base64.RawURLEncoding.DecodeString(sv.CT)
	if err != nil {
		t.Fatalf("decode ct: %v", err)
	}
	ct[len(ct)-1] ^= 0x01
	tamperedCT := apitypes.SealedValue{V: 1, Enc: sv.Enc, CT: base64.RawURLEncoding.EncodeToString(ct)}
	if _, err := Open(priv, tamperedCT, aad); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("Open with tampered ct: got %v, want ErrDecrypt", err)
	}

	enc, err := base64.RawURLEncoding.DecodeString(sv.Enc)
	if err != nil {
		t.Fatalf("decode enc: %v", err)
	}
	enc[0] ^= 0x01
	tamperedEnc := apitypes.SealedValue{V: 1, Enc: base64.RawURLEncoding.EncodeToString(enc), CT: sv.CT}
	if _, err := Open(priv, tamperedEnc, aad); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("Open with tampered enc: got %v, want ErrDecrypt", err)
	}
}

func TestOpen_BadVersionRejected(t *testing.T) {
	pub, priv, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	sv, err := Seal(pub, []byte("secret"), AADEnvSecret("app-7f3a9c"), rand.Reader)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	sv.V = 2
	if _, err := Open(priv, sv, AADEnvSecret("app-7f3a9c")); !errors.Is(err, ErrBadVersion) {
		t.Fatalf("Open with V:2: got %v, want ErrBadVersion", err)
	}
}

func TestSeal_IsRandomized(t *testing.T) {
	pub, _, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pt := []byte("same plaintext")
	aad := AADEnvSecret("app-7f3a9c")
	sv1, err := Seal(pub, pt, aad, rand.Reader)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	sv2, err := Seal(pub, pt, aad, rand.Reader)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if sv1.Enc == sv2.Enc && sv1.CT == sv2.CT {
		t.Fatalf("two seals of the same plaintext are identical; expected randomization")
	}
}

func TestSeal_EnvelopeIsBase64URLNoPadding(t *testing.T) {
	pub, _, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	sv, err := Seal(pub, []byte("secret"), AADEnvSecret("app-7f3a9c"), rand.Reader)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if strings.Contains(sv.Enc, "=") || strings.Contains(sv.CT, "=") {
		t.Fatalf("envelope fields must be base64url without padding: enc=%q ct=%q", sv.Enc, sv.CT)
	}
	if strings.ContainsAny(sv.Enc, "+/") || strings.ContainsAny(sv.CT, "+/") {
		t.Fatalf("envelope fields must be URL-safe base64: enc=%q ct=%q", sv.Enc, sv.CT)
	}
}

func TestSeal_EmptyPlaintextAllowed(t *testing.T) {
	pub, priv, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	aad := AADEnvSecret("app-7f3a9c")
	sv, err := Seal(pub, nil, aad, rand.Reader)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	got, err := Open(priv, sv, aad)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected empty plaintext, got %q", got)
	}
}

func TestSeal_LargePlaintext(t *testing.T) {
	pub, priv, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	pt := bytes.Repeat([]byte("x"), 64*1024)
	aad := AADEnvSecret("app-7f3a9c")
	sv, err := Seal(pub, pt, aad, rand.Reader)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	got, err := Open(priv, sv, aad)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("large plaintext mismatch (len %d vs %d)", len(got), len(pt))
	}
}

// TestOpen_OpaqueError: every failure mode returns the same ErrDecrypt, so
// callers get no oracle about why decryption failed.
func TestOpen_OpaqueError(t *testing.T) {
	pub, priv, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	aad := AADEnvSecret("app-7f3a9c")
	sv, err := Seal(pub, []byte("secret"), aad, rand.Reader)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	_, otherPriv, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	badEnc := apitypes.SealedValue{V: 1, Enc: "!!!not-base64url!!!", CT: sv.CT}
	badCT := apitypes.SealedValue{V: 1, Enc: sv.Enc, CT: "!!!not-base64url!!!"}
	badPriv := apitypes.SealedValue{V: 1, Enc: sv.Enc, CT: sv.CT}

	cases := []struct {
		name string
		priv []byte
		sv   apitypes.SealedValue
		aad  []byte
	}{
		{"wrong key", otherPriv, sv, aad},
		{"wrong aad", priv, sv, AADEnvSecret("other")},
		{"bad enc base64", priv, badEnc, aad},
		{"bad ct base64", priv, badCT, aad},
		{"bad private key bytes", []byte("not-a-key"), badPriv, aad},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Open(tc.priv, tc.sv, tc.aad); !errors.Is(err, ErrDecrypt) {
				t.Fatalf("got %v, want ErrDecrypt", err)
			}
		})
	}
}

// TestFrozenEnvelope_StillOpens is the regression guard for the wire
// format: a SealedValue generated once by this code and committed under
// testdata/ must always open with the committed test private key.
func TestFrozenEnvelope_StillOpens(t *testing.T) {
	// #nosec G304 -- fixed fixture filename.
	b, err := os.ReadFile(filepath.Join("testdata", "frozen_v1.json"))
	if err != nil {
		t.Fatalf("read frozen_v1.json: %v", err)
	}
	var f struct {
		PrivHex string `json:"priv_hex"`
		PubHex  string `json:"pub_hex"`
		Info    string `json:"info"`
		AAD     string `json:"aad"`
		Plain   string `json:"plain"`
		V       int    `json:"v"`
		Enc     string `json:"enc"`
		CT      string `json:"ct"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatalf("parse frozen_v1.json: %v", err)
	}
	if f.Info != Info {
		t.Fatalf("frozen envelope info %q != %q", f.Info, Info)
	}
	sv := apitypes.SealedValue{V: f.V, Enc: f.Enc, CT: f.CT}
	got, err := Open(mustHex(t, f.PrivHex), sv, []byte(f.AAD))
	if err != nil {
		t.Fatalf("frozen envelope no longer opens: %v", err)
	}
	if string(got) != f.Plain {
		t.Fatalf("frozen envelope plaintext mismatch: got %q want %q", got, f.Plain)
	}
}
