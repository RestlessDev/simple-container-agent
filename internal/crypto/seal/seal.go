// SPDX-License-Identifier: Apache-2.0

package seal

import (
	"encoding/base64"
	"errors"
	"io"

	"github.com/cloudflare/circl/hpke"
	"github.com/cloudflare/circl/kem"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Info is the HPKE info string for sealed secrets (guide §8.2).
const Info = "scagent-sealed-v1"

// BackupInfo is the HPKE info string for backup data-key wraps
// (guide §16.2).
const BackupInfo = "scagent-backup-v1"

// ErrBadVersion is returned by Open when the envelope version is not 1.
var ErrBadVersion = errors.New("seal: unsupported sealed value version")

// ErrDecrypt is the single opaque error for every decryption failure
// (guide §8.2: the agent gives no oracle about why).
var ErrDecrypt = errors.New("seal: decryption failed")

var suite = hpke.NewSuite(hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_ChaCha20Poly1305)

// scheme is the DHKEM(X25519, HKDF-SHA256) scheme of the suite.
func scheme() kem.Scheme {
	kemID, _, _ := suite.Params()
	return kemID.Scheme()
}

// GenerateKeyPair returns a fresh X25519 key pair (raw 32-byte keys).
// rnd supplies the seed so tests are deterministic; production passes
// crypto/rand.Reader.
func GenerateKeyPair(rnd io.Reader) (pub, priv []byte, err error) {
	scheme := scheme()
	seed := make([]byte, scheme.SeedSize())
	if _, err := io.ReadFull(rnd, seed); err != nil {
		return nil, nil, err
	}
	pk, sk := scheme.DeriveKeyPair(seed)
	pub, err = pk.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	priv, err = sk.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	return pub, priv, nil
}

// Seal encrypts plaintext to recipientPub with the given aad and returns
// the envelope. rnd supplies the ephemeral key (production passes
// crypto/rand.Reader).
func Seal(recipientPub []byte, plaintext, aad []byte, rnd io.Reader) (apitypes.SealedValue, error) {
	enc, ct, err := sealWithInfo(recipientPub, plaintext, aad, []byte(Info), rnd)
	if err != nil {
		return apitypes.SealedValue{}, err
	}
	return apitypes.SealedValue{
		V:   1,
		Enc: base64.RawURLEncoding.EncodeToString(enc),
		CT:  base64.RawURLEncoding.EncodeToString(ct),
	}, nil
}

// Open decrypts sv with recipientPriv and the given aad. Every failure
// mode returns ErrDecrypt (or ErrBadVersion for a wrong version), so
// callers cannot distinguish bad keys, bad AAD or tampering.
func Open(recipientPriv []byte, sv apitypes.SealedValue, aad []byte) ([]byte, error) {
	if sv.V != 1 {
		return nil, ErrBadVersion
	}
	enc, err := base64.RawURLEncoding.DecodeString(sv.Enc)
	if err != nil {
		return nil, ErrDecrypt
	}
	ct, err := base64.RawURLEncoding.DecodeString(sv.CT)
	if err != nil {
		return nil, ErrDecrypt
	}
	return openWithInfo(recipientPriv, enc, ct, []byte(Info), aad)
}

// openWithInfo is the internal primitive used by Open and by the RFC 9180
// known-answer test (whose info differs from ours).
func openWithInfo(recipientPriv, enc, ct, info, aad []byte) ([]byte, error) {
	sk, err := scheme().UnmarshalBinaryPrivateKey(recipientPriv)
	if err != nil {
		return nil, ErrDecrypt
	}
	receiver, err := suite.NewReceiver(sk, info)
	if err != nil {
		return nil, ErrDecrypt
	}
	opener, err := receiver.Setup(enc)
	if err != nil {
		return nil, ErrDecrypt
	}
	pt, err := opener.Open(ct, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// sealWithInfo is the internal primitive used by Seal and the backup-key
// wrap: it seals with an explicit info string.
func sealWithInfo(recipientPub, plaintext, aad, info []byte, rnd io.Reader) (enc, ct []byte, err error) {
	pk, err := scheme().UnmarshalBinaryPublicKey(recipientPub)
	if err != nil {
		return nil, nil, err
	}
	sender, err := suite.NewSender(pk, info)
	if err != nil {
		return nil, nil, err
	}
	enc, sealer, err := sender.Setup(rnd)
	if err != nil {
		return nil, nil, err
	}
	ct, err = sealer.Seal(plaintext, aad)
	if err != nil {
		return nil, nil, err
	}
	return enc, ct, nil
}

// SealRaw is the low-level HPKE primitive with a caller-chosen info
// string (guide §8.2 suite, base mode). It returns the raw enc and
// ciphertext bytes, not the scagent-sealed-v1 envelope; the backup
// data-key wrap (task 43) uses it with info "scagent-backup-v1".
func SealRaw(recipientPub, plaintext, aad, info []byte, rnd io.Reader) (enc, ct []byte, err error) {
	return sealWithInfo(recipientPub, plaintext, aad, info, rnd)
}

// OpenRaw opens a SealRaw ciphertext. Every failure mode returns
// ErrDecrypt.
func OpenRaw(recipientPriv, enc, ct, info, aad []byte) ([]byte, error) {
	return openWithInfo(recipientPriv, enc, ct, info, aad)
}
