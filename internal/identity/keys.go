// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"crypto/ed25519"
	"io"

	"golang.org/x/crypto/curve25519"
)

// NewWGPrivate returns a fresh WireGuard private key: 32 random bytes
// clamped per the WireGuard specification (b[0]&=248; b[31]&=127;
// b[31]|=64).
func NewWGPrivate(rnd io.Reader) ([32]byte, error) {
	var k [32]byte
	if _, err := io.ReadFull(rnd, k[:]); err != nil {
		return k, err
	}
	k[0] &= 248
	k[31] &= 127
	k[31] |= 64
	return k, nil
}

// WGPublic returns the Curve25519 public key for priv. The X25519
// function clamps the scalar internally, so a raw or already-clamped
// private key yields the same public key.
func WGPublic(priv [32]byte) [32]byte {
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		// Unreachable for a clamped key: the all-zero scalar (the only
		// error case) has bit 6 of byte 31 set by clamping.
		panic("identity: X25519 failed on a 32-byte scalar")
	}
	var out [32]byte
	copy(out[:], pub)
	return out
}

// newX25519KeyPair returns a fresh X25519 key pair (raw 32-byte keys).
func newX25519KeyPair(rnd io.Reader) (priv, pub []byte, err error) {
	priv = make([]byte, 32)
	if _, err := io.ReadFull(rnd, priv); err != nil {
		return nil, nil, err
	}
	pub, err = x25519Public(priv)
	if err != nil {
		return nil, nil, err
	}
	return priv, pub, nil
}

// x25519Public returns the X25519 public key for a raw 32-byte private
// key.
func x25519Public(priv []byte) ([]byte, error) {
	return curve25519.X25519(priv, curve25519.Basepoint)
}

// newEd25519KeyPair returns a fresh Ed25519 key pair generated from rnd.
func newEd25519KeyPair(rnd io.Reader) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(rnd)
	return priv, pub, err
}
