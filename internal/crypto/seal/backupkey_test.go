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

func randomDataKey(t *testing.T) [32]byte {
	t.Helper()
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return k
}

func TestWrapDataKey_RoundTrip(t *testing.T) {
	pub, priv, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	key := randomDataKey(t)
	w, err := WrapDataKey(pub, key, "app-7f3a9c", "2026-09-20T03-00-00Z", rand.Reader)
	if err != nil {
		t.Fatalf("WrapDataKey: %v", err)
	}
	if strings.Contains(w.Enc, "=") || strings.Contains(w.CT, "=") {
		t.Fatalf("wrap fields must be base64url without padding: enc=%q ct=%q", w.Enc, w.CT)
	}
	got, err := UnwrapDataKey(priv, w, "app-7f3a9c", "2026-09-20T03-00-00Z")
	if err != nil {
		t.Fatalf("UnwrapDataKey: %v", err)
	}
	if !bytes.Equal(got[:], key[:]) {
		t.Fatalf("unwrap mismatch: got %x want %x", got, key)
	}
}

// TestWrapDataKey_UsesBackupInfoNotSealedInfo proves the two info strings
// are distinct: a wrap does not open through Open with Info, and a Seal
// value does not open through UnwrapDataKey.
func TestWrapDataKey_UsesBackupInfoNotSealedInfo(t *testing.T) {
	pub, priv, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	key := randomDataKey(t)
	w, err := WrapDataKey(pub, key, "app-7f3a9c", "2026-09-20T03-00-00Z", rand.Reader)
	if err != nil {
		t.Fatalf("WrapDataKey: %v", err)
	}
	sv := apitypes.SealedValue{V: 1, Enc: w.Enc, CT: w.CT}
	if _, err := Open(priv, sv, AADBackupDataKey("app-7f3a9c", "2026-09-20T03-00-00Z")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrap opened through Open with Info: got %v, want ErrDecrypt", err)
	}

	sealed, err := Seal(pub, []byte("secret"), AADEnvSecret("app-7f3a9c"), rand.Reader)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if _, err := UnwrapDataKey(priv, WrappedKey{Enc: sealed.Enc, CT: sealed.CT}, "app-7f3a9c", "2026-09-20T03-00-00Z"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("Seal value opened through UnwrapDataKey: got %v, want ErrDecrypt", err)
	}
}

// TestUnwrapDataKey_WrongBackupIDOrDeploymentIDFails: the AAD binds the
// wrap to one deployment and one backup; changing either id, or the
// data_key suffix, gives ErrDecrypt.
func TestUnwrapDataKey_WrongBackupIDOrDeploymentIDFails(t *testing.T) {
	pub, priv, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	key := randomDataKey(t)
	w, err := WrapDataKey(pub, key, "app-7f3a9c", "2026-09-20T03-00-00Z", rand.Reader)
	if err != nil {
		t.Fatalf("WrapDataKey: %v", err)
	}

	cases := []struct {
		name         string
		deploymentID string
		backupID     string
	}{
		{"wrong deployment", "app-7f3a9c-other", "2026-09-20T03-00-00Z"},
		{"wrong backup", "app-7f3a9c", "2026-09-21T03-00-00Z"},
		{"both wrong", "other", "other"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := UnwrapDataKey(priv, w, tc.deploymentID, tc.backupID); !errors.Is(err, ErrDecrypt) {
				t.Fatalf("got %v, want ErrDecrypt", err)
			}
		})
	}
}

func TestUnwrapDataKey_WrongRecipientFails(t *testing.T) {
	pub, _, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	_, otherPriv, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	key := randomDataKey(t)
	w, err := WrapDataKey(pub, key, "app-7f3a9c", "2026-09-20T03-00-00Z", rand.Reader)
	if err != nil {
		t.Fatalf("WrapDataKey: %v", err)
	}
	if _, err := UnwrapDataKey(otherPriv, w, "app-7f3a9c", "2026-09-20T03-00-00Z"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v, want ErrDecrypt", err)
	}
}

// TestUnwrapDataKey_Not32BytesFails: a wrap of 31 or 33 bytes made via the
// internal function is rejected (the wrap plaintext must be exactly the
// raw 32-byte data key).
func TestUnwrapDataKey_Not32BytesFails(t *testing.T) {
	pub, priv, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	aad := AADBackupDataKey("app-7f3a9c", "2026-09-20T03-00-00Z")
	for _, n := range []int{31, 33} {
		enc, ct, err := sealWithInfo(pub, bytes.Repeat([]byte{0xAB}, n), aad, []byte(BackupInfo), rand.Reader)
		if err != nil {
			t.Fatalf("sealWithInfo(%d bytes): %v", n, err)
		}
		w := WrappedKey{
			Enc: base64.RawURLEncoding.EncodeToString(enc),
			CT:  base64.RawURLEncoding.EncodeToString(ct),
		}
		if _, err := UnwrapDataKey(priv, w, "app-7f3a9c", "2026-09-20T03-00-00Z"); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("wrap of %d bytes: got %v, want ErrDecrypt", n, err)
		}
	}
}

func TestWrapDataKey_IsRandomized(t *testing.T) {
	pub, _, err := GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	key := randomDataKey(t)
	w1, err := WrapDataKey(pub, key, "app-7f3a9c", "2026-09-20T03-00-00Z", rand.Reader)
	if err != nil {
		t.Fatalf("WrapDataKey: %v", err)
	}
	w2, err := WrapDataKey(pub, key, "app-7f3a9c", "2026-09-20T03-00-00Z", rand.Reader)
	if err != nil {
		t.Fatalf("WrapDataKey: %v", err)
	}
	if w1.Enc == w2.Enc && w1.CT == w2.CT {
		t.Fatalf("two wraps of the same key are identical; expected randomization")
	}
}

// TestFrozenBackupWrap_StillUnwraps is the regression guard for manifest
// recipients (task 43 relies on it): the committed wrap plus its test
// private key must always unwrap to the committed data key.
func TestFrozenBackupWrap_StillUnwraps(t *testing.T) {
	// #nosec G304 -- fixed fixture filename.
	b, err := os.ReadFile(filepath.Join("testdata", "backup_wrap_frozen.json"))
	if err != nil {
		t.Fatalf("read backup_wrap_frozen.json: %v", err)
	}
	var f struct {
		PrivHex      string `json:"priv_hex"`
		PubHex       string `json:"pub_hex"`
		Info         string `json:"info"`
		DeploymentID string `json:"deployment_id"`
		BackupID     string `json:"backup_id"`
		DataKeyHex   string `json:"data_key_hex"`
		Enc          string `json:"enc"`
		CT           string `json:"ct"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatalf("parse backup_wrap_frozen.json: %v", err)
	}
	if f.Info != BackupInfo {
		t.Fatalf("frozen wrap info %q != %q", f.Info, BackupInfo)
	}
	priv, err := hex.DecodeString(f.PrivHex)
	if err != nil {
		t.Fatalf("decode priv: %v", err)
	}
	got, err := UnwrapDataKey(priv, WrappedKey{Enc: f.Enc, CT: f.CT}, f.DeploymentID, f.BackupID)
	if err != nil {
		t.Fatalf("frozen wrap no longer unwraps: %v", err)
	}
	want, err := hex.DecodeString(f.DataKeyHex)
	if err != nil {
		t.Fatalf("decode data key: %v", err)
	}
	if !bytes.Equal(got[:], want) {
		t.Fatalf("frozen wrap data key mismatch: got %x want %x", got, want)
	}
}
