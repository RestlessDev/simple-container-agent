// SPDX-License-Identifier: Apache-2.0

// Package archive implements the encrypted part set of a backup
// (guide §16.2): spec/secrets/volume streams chunked with AES-256-GCM,
// the plaintext MAC-authenticated manifest, data-key wrapping and the
// tar volume format. It knows nothing about S3 (task 44) or the
// restore pipeline (task 45).
package archive

import (
	"crypto/sha256"
	"errors"
	"io"

	"golang.org/x/crypto/hkdf"
)

// DataKey is the one random 32-byte key per backup. It never leaves the
// agent unwrapped except inside restore_from.sealed_key (task 45).
type DataKey [32]byte

// ErrTooManyParts is returned when a volume stream needs more than 1000
// parts (about 62 GiB compressed); the guide defines no wider suffix.
var ErrTooManyParts = errors.New("archive: stream needs more than 1000 parts")

// NewDataKey returns a fresh random data key.
func NewDataKey(rnd io.Reader) (DataKey, error) {
	var dk DataKey
	if _, err := io.ReadFull(rnd, dk[:]); err != nil {
		return DataKey{}, err
	}
	return dk, nil
}

// StreamKey derives the per-stream encryption key (guide §16.2):
// HKDF-SHA256(ikm = data_key, salt = empty, info = "scagent-part-v1|" +
// stream, L = 32).
func StreamKey(dk DataKey, stream string) [32]byte {
	var out [32]byte
	r := hkdf.New(sha256.New, dk[:], nil, []byte("scagent-part-v1|"+stream))
	_, _ = io.ReadFull(r, out[:])
	return out
}

// ManifestMACKey derives the manifest MAC key (guide §16.2):
// HKDF-SHA256(ikm = data_key, salt = empty, info =
// "scagent-manifest-mac-v1", L = 32).
func ManifestMACKey(dk DataKey) [32]byte {
	var out [32]byte
	r := hkdf.New(sha256.New, dk[:], nil, []byte("scagent-manifest-mac-v1"))
	_, _ = io.ReadFull(r, out[:])
	return out
}
