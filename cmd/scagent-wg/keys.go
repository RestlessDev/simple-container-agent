// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"strings"

	"golang.org/x/crypto/curve25519"
)

// genKeypair generates a WireGuard keypair (X25519) in pure Go. The
// private key is 32 random bytes clamped per the X25519 spec; the public
// key is the corresponding Curve25519 point. Both are returned in the
// format of `wg genkey` / `wg pubkey`: 44 characters of padded base64. The
// wg tool refuses any other length.
func genKeypair() (priv, pub []byte, err error) {
	rawPriv, err := genPrivateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	priv = []byte(base64.StdEncoding.EncodeToString(rawPriv))
	pub, err = derivePublicKey(priv)
	if err != nil {
		return nil, nil, err
	}
	return priv, pub, nil
}

// genPrivateKey returns a clamped X25519 private key (raw 32 bytes).
func genPrivateKey(rnd io.Reader) ([]byte, error) {
	var b [32]byte
	if _, err := io.ReadFull(rnd, b[:]); err != nil {
		return nil, err
	}
	// Clamp per RFC 7748.
	b[0] &= 248
	b[31] &= 127
	b[31] |= 64
	return b[:], nil
}

// decodeKey decodes a base64 key file. The padding may be missing: versions
// up to 0.2.0 wrote the files without it.
func decodeKey(key []byte) ([]byte, error) {
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(string(key)), "="))
	if err != nil {
		return nil, err
	}
	if len(raw) != 32 {
		return nil, errors.New("scagent-wg: a key must be 32 bytes")
	}
	return raw, nil
}

// derivePublicKey computes the X25519 public key for a base64 private key.
func derivePublicKey(priv []byte) ([]byte, error) {
	raw, err := decodeKey(priv)
	if err != nil {
		return nil, err
	}
	pub, err := curve25519.X25519(raw, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	return []byte(base64.StdEncoding.EncodeToString(pub)), nil
}
