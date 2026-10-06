// SPDX-License-Identifier: Apache-2.0

package archive

import (
	"bytes"
	"errors"
	"io"
	"strconv"
	"testing"
)

// testStream builds readers over each part's byte range of the buffer.
// split is an optional byte index to truncate the last reader's head.
type partRanges struct {
	buf   []byte
	sizes []int64
}

func rangesOf(parts []PartInfo, buf []byte) partRanges {
	sizes := make([]int64, len(parts))
	o := 0
	for i, p := range parts {
		sizes[i] = p.Size
		o += int(p.Size)
	}
	return partRanges{buf: buf, sizes: sizes}
}

func (r partRanges) readers() []io.Reader {
	out := make([]io.Reader, 0, len(r.sizes))
	o := int64(0)
	for _, s := range r.sizes {
		out = append(out, bytes.NewReader(r.buf[o:o+s]))
		o += s
	}
	return out
}

// TestStream_RoundTrip_DefaultOptions encrypts/decrypts with production
// defaults across sizes exercising empty, full and short final chunks.
func TestStream_RoundTrip_DefaultOptions(t *testing.T) {
	dk := testDataKey(t)
	for _, size := range []int{0, 1, 5, 4096, 1<<20 - 1, 1 << 20, 1<<20 + 1, 5 << 20,
		63 << 20, 127 * (1 << 20), (1<<20 + 32) * 4} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			pt := deterministic(size, 0xA5)
			var buf bytes.Buffer
			parts, bytesOut, err := EncryptStream(dk, "2026-09-20T03-00-00Z", "spec", "spec.json", bytes.NewReader(pt), &sliceSink{w: &buf}, Options{})
			if err != nil {
				t.Fatalf("EncryptStream: %v", err)
			}
			if bytesOut != int64(len(pt)) {
				t.Fatalf("bytes %d want %d", bytesOut, len(pt))
			}
			var got bytes.Buffer
			if err := DecryptStream(dk, "2026-09-20T03-00-00Z", "spec", rangesOf(parts, buf.Bytes()).readers(), &got, Options{}); err != nil {
				t.Fatalf("DecryptStream: %v", err)
			}
			if !bytes.Equal(got.Bytes(), pt) {
				t.Fatalf("decrypted %d bytes want %d", got.Len(), len(pt))
			}
		})
	}
}

// TestStream_MultiPart_SmallChunks exercises chunk/part boundaries with
// several parts per stream.
func TestStream_MultiPart_SmallChunks(t *testing.T) {
	dk := testDataKey(t)
	pt := deterministic(20<<10, 0xBB)
	var buf bytes.Buffer
	parts, _, err := EncryptStream(dk, "2026-09-20T03-00-00Z", "volume:pgdata", "v/pg", bytes.NewReader(pt), &sliceSink{w: &buf}, Options{ChunkSize: 709, ChunksPerPart: 4})
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	var got bytes.Buffer
	if err := DecryptStream(dk, "2026-09-20T03-00-00Z", "volume:pgdata", rangesOf(parts, buf.Bytes()).readers(), &got, Options{ChunkSize: 709, ChunksPerPart: 4}); err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(got.Bytes(), pt) {
		t.Fatalf("multi-part round trip mismatch")
	}
}

// TestStream_WrongKeyOrIDFails: different key, backup id or stream must
// each fail with ErrDecrypt.
func TestStream_WrongKeyOrIDFails(t *testing.T) {
	dk := testDataKey(t)
	pt := deterministic(2<<20+7, 0x11)
	var buf bytes.Buffer
	parts, _, err := EncryptStream(dk, "2026-09-20T03-00-00Z", "volume:pgdata", "v/pg", bytes.NewReader(pt), &sliceSink{w: &buf}, Options{ChunkSize: 4096, ChunksPerPart: 3})
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	rd := rangesOf(parts, buf.Bytes()).readers()
	cases := []struct {
		name string
		dk   DataKey
		bID  string
		str  string
	}{
		{"wrong key", func() DataKey { k := testDataKey(t); return k }(), "2026-09-20T03-00-00Z", "volume:pgdata"},
		{"wrong backup", dk, "2026-09-21T03-00-00Z", "volume:pgdata"},
		{"wrong stream", dk, "2026-09-20T03-00-00Z", "volume:other"},
	}
	for _, tc := range cases {
		var got bytes.Buffer
		if err := DecryptStream(tc.dk, tc.bID, tc.str, rd, &got, Options{ChunkSize: 4096, ChunksPerPart: 3}); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("%s: got %v, want ErrDecrypt", tc.name, err)
		}
	}
}

// TestStream_TamperAndTruncateFails verifies GCM catches a flipped
// ciphertext bit and that a truncated stream (missing the final chunk) is
// rejected.
func TestStream_TamperAndTruncateFails(t *testing.T) {
	dk := testDataKey(t)
	pt := deterministic(3<<20+9, 0x33)
	var buf bytes.Buffer
	parts, _, err := EncryptStream(dk, "2026-09-20T03-00-00Z", "volume:pgdata", "v/pg", bytes.NewReader(pt), &sliceSink{w: &buf}, Options{ChunkSize: 4096, ChunksPerPart: 2})
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	full := buf.Bytes()

	// Flip one ciphertext bit in the first part.
	mut := append([]byte(nil), full...)
	mut[10] ^= 0x01
	t.Run("flip-bit", func(t *testing.T) {
		var got bytes.Buffer
		err := DecryptStream(dk, "2026-09-20T03-00-00Z", "volume:pgdata", rangesOf(parts, mut).readers(), &got, Options{ChunkSize: 4096, ChunksPerPart: 2})
		if !errors.Is(err, ErrDecrypt) {
			t.Fatalf("flip-bit: got %v, want ErrDecrypt", err)
		}
	})

	// Truncate the stream before the final chunk (drop last chunk+tag).
	total := int64(0)
	for _, p := range parts {
		total += p.Size
	}
	t.Run("truncate", func(t *testing.T) {
		var got bytes.Buffer
		trunc := full[:total-1] // drop the last byte of the stream
		// Rebuild readers sized by parts but over truncated buffer.
		readers := make([]io.Reader, 0, len(parts))
		o := int64(0)
		for _, s := range rangesOf(parts, full).sizes {
			end := o + s
			seg := trunc
			if end <= o {
				seg = seg[o:o]
			} else if end <= int64(len(trunc)) {
				seg = trunc[o:end]
			} else {
				seg = trunc[o:]
			}
			readers = append(readers, bytes.NewReader(seg))
			o += s
		}
		if err := DecryptStream(dk, "2026-09-20T03-00-00Z", "volume:pgdata", readers, &got, Options{ChunkSize: 4096, ChunksPerPart: 2}); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("truncate: got %v, want ErrDecrypt", err)
		}
	})
}

func deterministic(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = seed + byte(i*7)
	}
	return b
}
