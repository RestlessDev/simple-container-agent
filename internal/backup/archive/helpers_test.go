// SPDX-License-Identifier: Apache-2.0

package archive

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/seal"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// sliceSink collects everything written to it in a single buffer.
type sliceSink struct {
	w *bytes.Buffer
}

func (s *sliceSink) NewPart(name string) (io.WriteCloser, error) {
	return nopWriteCloser{s.w}, nil
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

// partReader yields parts as independent readers over the buffer.
func partReaders(buf []byte, sizes []int64) []io.Reader {
	out := make([]io.Reader, 0, len(sizes))
	off := int64(0)
	for _, size := range sizes {
		end := off + size
		out = append(out, bytes.NewReader(buf[off:end]))
		off = end
	}
	return out
}

// sha256sum returns the hex sha256 of b.
func sha256sum(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

// loadKAT reads a testdata file relative to the test's package dir.
func loadKAT(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return b
}

// loadKATOptional reads a testdata file, returning nil when it is missing
// (so a test can skip rather than fail).
func loadKATOptional(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read %s: %v", name, err)
	}
	return b
}

func mustJSONUnmarshal(t *testing.T, b []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("json unmarshal: %v", err)
	}
}

// mustHex decodes the hex src into dst (must fit).
func mustHex(t *testing.T, src string, dst []byte) {
	t.Helper()
	n, err := hex.Decode(dst, []byte(src))
	if err != nil || n != len(dst) {
		t.Fatalf("decode hex %q (n=%d): %v", src, n, err)
	}
}

// mustParseManifest parses a manifest from raw JSON.
func mustParseManifest(t *testing.T, raw []byte) *apitypes.Manifest {
	t.Helper()
	var m apitypes.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	return &m
}

// testDataKey returns a fixed nonzero data key for deterministic tests.
func testDataKey(t *testing.T) DataKey {
	t.Helper()
	var dk DataKey
	if _, err := io.ReadFull(rand.Reader, dk[:]); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return dk
}

// sealGenerateKey wraps seal.GenerateKeyPair for tests (raw byte slices).
func sealGenerateKey(t *testing.T) (pub, priv []byte, err error) {
	t.Helper()
	return seal.GenerateKeyPair(rand.Reader)
}
