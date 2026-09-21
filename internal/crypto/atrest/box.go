// SPDX-License-Identifier: Apache-2.0

package atrest

import (
	"errors"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

// Version is the format version byte at the head of every blob.
const Version byte = 0x01

// ErrDecrypt is the single opaque error for every decryption failure.
var ErrDecrypt = errors.New("atrest: decryption failed")

// Box encrypts and decrypts blobs with a fixed 32-byte key.
type Box struct {
	key [32]byte
}

// NewBox returns a Box using key.
func NewBox(key [32]byte) *Box {
	return &Box{key: key}
}

// Encrypt returns blob = 0x01 | nonce(24) | ciphertext+tag. The nonce is
// 24 random bytes from rnd (production passes crypto/rand.Reader); with
// 192-bit random nonces collisions are not a practical concern.
func (b *Box) Encrypt(plain, aad []byte, rnd io.Reader) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(b.key[:])
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rnd, nonce); err != nil {
		return nil, err
	}
	ct := aead.Seal(nil, nonce, plain, aad)
	blob := make([]byte, 0, 1+len(nonce)+len(ct))
	blob = append(blob, Version)
	blob = append(blob, nonce...)
	blob = append(blob, ct...)
	return blob, nil
}

// Decrypt opens a blob produced by Encrypt. Every failure mode returns
// ErrDecrypt.
func (b *Box) Decrypt(blob, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(b.key[:])
	if err != nil {
		return nil, ErrDecrypt
	}
	if len(blob) < 1+aead.NonceSize()+aead.Overhead() {
		return nil, ErrDecrypt
	}
	if blob[0] != Version {
		return nil, ErrDecrypt
	}
	nonce := blob[1 : 1+aead.NonceSize()]
	ct := blob[1+aead.NonceSize():]
	pt, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}
