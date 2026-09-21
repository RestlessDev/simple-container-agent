// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"net/http"
	"strconv"
	"time"
)

// Sign signs r with priv and sets the four X-SCA-* headers (guide §7.2).
// body must be the exact bytes that will be sent; it is hashed, never
// re-serialized. The request body itself is not touched.
func Sign(priv ed25519.PrivateKey, keyID string, r *http.Request, body []byte, ts time.Time, nonce string) {
	canon := CanonicalRequest(r.Method, r.URL.EscapedPath(), r.URL.RawQuery, ts.Unix(), nonce, body)
	sig := ed25519.Sign(priv, canon)
	r.Header.Set("X-SCA-Key-Id", keyID)
	r.Header.Set("X-SCA-Timestamp", strconv.FormatInt(ts.Unix(), 10))
	r.Header.Set("X-SCA-Nonce", nonce)
	r.Header.Set("X-SCA-Signature", base64.RawURLEncoding.EncodeToString(sig))
}

// NewNonce returns a fresh nonce: 16 random bytes, base64url without
// padding (22 chars), within the 16–64 chars of [A-Za-z0-9_-] the guide
// requires.
func NewNonce(rnd io.Reader) (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(rnd, b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}
