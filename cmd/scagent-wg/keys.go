// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"

	"golang.org/x/crypto/curve25519"
)

// genKeypair generates a WireGuard keypair (X25519) in pure Go. The
// private key is 32 random bytes clamped per the X25519 spec; the public
// key is the corresponding Curve25519 point. Both are returned base64
// (no padding), matching `wg genkey` / `wg pubkey` output.
func genKeypair() (priv, pub []byte, err error) {
	rawPriv, err := genPrivateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	priv = []byte(base64.RawStdEncoding.EncodeToString(rawPriv))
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

// derivePublicKey computes the X25519 public key for a base64 private key.
func derivePublicKey(priv []byte) ([]byte, error) {
	raw, err := base64.RawStdEncoding.DecodeString(string(priv))
	if err != nil {
		return nil, err
	}
	if len(raw) != 32 {
		return nil, errors.New("scagent-wg: private key must be 32 bytes")
	}
	pub, err := curve25519.X25519(raw, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	return []byte(base64.RawStdEncoding.EncodeToString(pub)), nil
}
