// SPDX-License-Identifier: Apache-2.0

package atrest

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func testKey(t *testing.T) [32]byte {
	t.Helper()
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return k
}

// fixedReader serves a fixed byte stream, then EOF, making Encrypt
// deterministic in tests.
type fixedReader struct{ b []byte }

func (r *fixedReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}

func TestBox_RoundTrip(t *testing.T) {
	b := NewBox(testKey(t))
	blob, err := b.Encrypt([]byte("secret"), []byte("aad"), rand.Reader)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	pt, err := b.Decrypt(blob, []byte("aad"))
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if string(pt) != "secret" {
		t.Fatalf("round-trip mismatch: got %q", pt)
	}
}

func TestBox_WrongAADFails(t *testing.T) {
	b := NewBox(testKey(t))
	blob, err := b.Encrypt([]byte("secret"), []byte("aad"), rand.Reader)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if _, err := b.Decrypt(blob, []byte("other")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v, want ErrDecrypt", err)
	}
}

func TestBox_TamperFails(t *testing.T) {
	b := NewBox(testKey(t))
	blob, err := b.Encrypt([]byte("secret"), []byte("aad"), rand.Reader)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	blob[len(blob)-1] ^= 0x01
	if _, err := b.Decrypt(blob, []byte("aad")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v, want ErrDecrypt", err)
	}
}

func TestBox_TruncatedFails(t *testing.T) {
	b := NewBox(testKey(t))
	blob, err := b.Encrypt([]byte("secret"), []byte("aad"), rand.Reader)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	for _, n := range []int{0, 1, 24, 40, len(blob) - 1} {
		if _, err := b.Decrypt(blob[:n], []byte("aad")); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("truncated to %d bytes: got %v, want ErrDecrypt", n, err)
		}
	}
}

func TestBox_UnknownVersionByteFails(t *testing.T) {
	b := NewBox(testKey(t))
	blob, err := b.Encrypt([]byte("secret"), []byte("aad"), rand.Reader)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	blob[0] = 0x02
	if _, err := b.Decrypt(blob, []byte("aad")); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("got %v, want ErrDecrypt", err)
	}
}

func TestBox_NonceUniquePerEncrypt(t *testing.T) {
	b := NewBox(testKey(t))
	blob1, err := b.Encrypt([]byte("secret"), []byte("aad"), fixedRnd("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	blob2, err := b.Encrypt([]byte("secret"), []byte("aad"), fixedRnd("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Equal(blob1[1:25], blob2[1:25]) {
		t.Fatalf("nonces are identical across encrypts")
	}
}

func TestBox_LayoutIsVersionNonceCiphertext(t *testing.T) {
	b := NewBox(testKey(t))
	plain := []byte("hello world")
	blob, err := b.Encrypt(plain, []byte("aad"), rand.Reader)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if blob[0] != 1 {
		t.Fatalf("version byte: got %d, want 1", blob[0])
	}
	if want := 1 + 24 + len(plain) + 16; len(blob) != want {
		t.Fatalf("blob length: got %d, want %d", len(blob), want)
	}
}

// TestBox_FrozenBlobStillDecrypts is the regression guard for the at-rest
// format: a blob generated once by this code and committed under testdata/
// must always decrypt with the committed key.
func TestBox_FrozenBlobStillDecrypts(t *testing.T) {
	// #nosec G304 -- fixed fixture filename.
	b, err := os.ReadFile(filepath.Join("testdata", "frozen_v1.json"))
	if err != nil {
		t.Fatalf("read frozen_v1.json: %v", err)
	}
	var f struct {
		KeyHex string `json:"key_hex"`
		AAD    string `json:"aad"`
		Plain  string `json:"plain"`
		Blob   string `json:"blob_hex"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatalf("parse frozen_v1.json: %v", err)
	}
	key, err := hex.DecodeString(f.KeyHex)
	if err != nil {
		t.Fatalf("decode key: %v", err)
	}
	var k [32]byte
	copy(k[:], key)
	blob, err := hex.DecodeString(f.Blob)
	if err != nil {
		t.Fatalf("decode blob: %v", err)
	}
	pt, err := NewBox(k).Decrypt(blob, []byte(f.AAD))
	if err != nil {
		t.Fatalf("frozen blob no longer decrypts: %v", err)
	}
	if string(pt) != f.Plain {
		t.Fatalf("frozen blob plaintext mismatch: got %q want %q", pt, f.Plain)
	}
}

func fixedRnd(hexStr string) io.Reader {
	b, err := hex.DecodeString(hexStr)
	if err != nil {
		panic(err)
	}
	return &fixedReader{b: b}
}
