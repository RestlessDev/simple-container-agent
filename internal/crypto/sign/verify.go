// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

// DefaultWindow is the accepted timestamp skew in each direction
// (guide §7.4: more than 60 s is stale).
const DefaultWindow = 60 * time.Second

// DefaultNonceTTL is the nonce memory: 2*Window + slack, so a request
// accepted at the edge of the window cannot be replayed after its nonce
// expired while its timestamp is still valid (guide §7.4: ~150 s).
const DefaultNonceTTL = 150 * time.Second

var noncePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

// ErrKind classifies a verification failure.
type ErrKind int

const (
	// ErrMissing means one or more X-SCA-* headers are absent.
	ErrMissing ErrKind = iota
	// ErrMalformed means the timestamp, nonce or signature is not in the
	// required form.
	ErrMalformed
	// ErrUnknownKey means the key id is not pinned.
	ErrUnknownKey
	// ErrStale means the timestamp is more than Window from the clock.
	ErrStale
	// ErrBadSignature means the signature does not verify.
	ErrBadSignature
	// ErrReplayed means the (key id, nonce) was already seen.
	ErrReplayed
)

// VerifyError is the error returned by Verifier.Verify; Kind classifies it
// for the HTTP layer (task 10 maps it to 401 with details.reason).
type VerifyError struct {
	Kind ErrKind
	Msg  string
}

// Error implements error.
func (e *VerifyError) Error() string { return e.Msg }

// Verifier checks the four X-SCA-* headers of a request (guide §7.2–§7.4).
type Verifier struct {
	Keys   *KeySet
	Clock  sys.Clock
	Nonces *NonceCache
	Window time.Duration
}

// Verify validates r and returns the pinned key that signed it. Order of
// checks: headers present → key id known → timestamp window → nonce format
// → signature → then the nonce is recorded. Recording the nonce only after
// the signature verifies stops unauthenticated clients from filling the
// cache and blocking real requests.
func (v *Verifier) Verify(r *http.Request, body []byte) (PinnedKey, error) {
	keyID := r.Header.Get("X-SCA-Key-Id")
	tsStr := r.Header.Get("X-SCA-Timestamp")
	nonce := r.Header.Get("X-SCA-Nonce")
	sigStr := r.Header.Get("X-SCA-Signature")
	if keyID == "" || tsStr == "" || nonce == "" || sigStr == "" {
		return PinnedKey{}, &VerifyError{Kind: ErrMissing, Msg: "sign: missing X-SCA-* headers"}
	}

	pk, ok := v.Keys.Lookup(keyID)
	if !ok {
		return PinnedKey{}, &VerifyError{Kind: ErrUnknownKey, Msg: fmt.Sprintf("sign: unknown key id %q", keyID)}
	}

	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return PinnedKey{}, &VerifyError{Kind: ErrMalformed, Msg: "sign: malformed timestamp"}
	}
	window := v.Window
	if window == 0 {
		window = DefaultWindow
	}
	now := v.Clock.Now().Unix()
	if diff := now - ts; diff > int64(window/time.Second) || diff < -int64(window/time.Second) {
		return PinnedKey{}, &VerifyError{Kind: ErrStale, Msg: "sign: timestamp outside the accepted window"}
	}

	if !noncePattern.MatchString(nonce) {
		return PinnedKey{}, &VerifyError{Kind: ErrMalformed, Msg: "sign: malformed nonce"}
	}

	sig, err := base64.RawURLEncoding.DecodeString(sigStr)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return PinnedKey{}, &VerifyError{Kind: ErrMalformed, Msg: "sign: malformed signature"}
	}

	canon := CanonicalRequest(r.Method, r.URL.EscapedPath(), r.URL.RawQuery, ts, nonce, body)
	if !ed25519.Verify(pk.Pub, canon, sig) {
		return PinnedKey{}, &VerifyError{Kind: ErrBadSignature, Msg: "sign: bad signature"}
	}

	if v.Nonces != nil && v.Nonces.Seen(keyID, nonce) {
		return PinnedKey{}, &VerifyError{Kind: ErrReplayed, Msg: "sign: replayed nonce"}
	}
	return pk, nil
}
