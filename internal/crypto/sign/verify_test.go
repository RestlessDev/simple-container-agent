// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

const testNonce = "Zx3yQp0mF7aBn2cD9eG5hA"

func testVerifier(t *testing.T, at time.Time) (*Verifier, ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	priv := guidePrivateKey(t)
	pub := priv.Public().(ed25519.PublicKey)
	clk := sys.NewFakeClock(at)
	return &Verifier{
		Keys:   NewKeySet(PinnedKey{ID: "k1", Pub: pub, Role: RoleAdmin}),
		Clock:  clk,
		Nonces: NewNonceCache(clk, DefaultNonceTTL, 1000),
		Window: DefaultWindow,
	}, priv, pub
}

func signedRequest(t *testing.T, priv ed25519.PrivateKey, method, path, query string, body []byte, ts time.Time, nonce string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, "https://agent.example.com"+path, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.URL.RawQuery = query
	Sign(priv, "k1", req, body, ts, nonce)
	return req
}

func TestVerify_AcceptsFreshRequest(t *testing.T) {
	at := time.Unix(guideTimestamp, 0)
	v, priv, _ := testVerifier(t, at)
	req := signedRequest(t, priv, "POST", "/v1/deployments/app-7f3a9c/redeploy", "service=web", []byte(guideBody), at, testNonce)
	pk, err := v.Verify(req, []byte(guideBody))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if pk.ID != "k1" {
		t.Errorf("key id = %q, want k1", pk.ID)
	}
}

func TestVerify_MissingHeaders(t *testing.T) {
	at := time.Unix(guideTimestamp, 0)
	v, priv, _ := testVerifier(t, at)
	body := []byte(guideBody)
	req := signedRequest(t, priv, "POST", "/v1/deployments/app-7f3a9c/redeploy", "service=web", body, at, testNonce)
	for _, h := range []string{"X-SCA-Key-Id", "X-SCA-Timestamp", "X-SCA-Nonce", "X-SCA-Signature"} {
		req.Header.Del(h)
		if _, err := v.Verify(req, body); err == nil {
			t.Errorf("missing %s accepted", h)
		} else if ve, ok := err.(*VerifyError); !ok || ve.Kind != ErrMissing {
			t.Errorf("missing %s: error = %v, want ErrMissing", h, err)
		}
	}
}

func TestVerify_MalformedTimestampNonceSignature(t *testing.T) {
	at := time.Unix(guideTimestamp, 0)
	v, priv, _ := testVerifier(t, at)
	body := []byte(guideBody)
	req := signedRequest(t, priv, "POST", "/v1/deployments/app-7f3a9c/redeploy", "service=web", body, at, testNonce)

	req.Header.Set("X-SCA-Timestamp", "not-a-number")
	if _, err := v.Verify(req, body); !isKind(err, ErrMalformed) {
		t.Errorf("malformed timestamp: error = %v, want ErrMalformed", err)
	}
	req.Header.Set("X-SCA-Timestamp", "1789946012")

	req.Header.Set("X-SCA-Signature", "!!!not-base64!!!")
	if _, err := v.Verify(req, body); !isKind(err, ErrMalformed) {
		t.Errorf("malformed signature: error = %v, want ErrMalformed", err)
	}
	req.Header.Set("X-SCA-Signature", base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	if _, err := v.Verify(req, body); !isKind(err, ErrMalformed) {
		t.Errorf("short signature: error = %v, want ErrMalformed", err)
	}
}

func TestVerify_UnknownKey(t *testing.T) {
	at := time.Unix(guideTimestamp, 0)
	v, priv, _ := testVerifier(t, at)
	body := []byte(guideBody)
	req := signedRequest(t, priv, "POST", "/v1/deployments/app-7f3a9c/redeploy", "service=web", body, at, testNonce)
	req.Header.Set("X-SCA-Key-Id", "nope")
	if _, err := v.Verify(req, body); !isKind(err, ErrUnknownKey) {
		t.Errorf("unknown key: error = %v, want ErrUnknownKey", err)
	}
}

func TestVerify_StaleTimestamp(t *testing.T) {
	at := time.Unix(guideTimestamp, 0)
	v, priv, _ := testVerifier(t, at)
	body := []byte(guideBody)
	// 61 s in the past: rejected.
	req := signedRequest(t, priv, "POST", "/v1/deployments/app-7f3a9c/redeploy", "service=web", body, at.Add(-61*time.Second), testNonce)
	if _, err := v.Verify(req, body); !isKind(err, ErrStale) {
		t.Errorf("61s stale: error = %v, want ErrStale", err)
	}
	// 59 s in the past: accepted.
	req = signedRequest(t, priv, "POST", "/v1/deployments/app-7f3a9c/redeploy", "service=web", body, at.Add(-59*time.Second), "Zx3yQp0mF7aBn2cD9eG5hB")
	if _, err := v.Verify(req, body); err != nil {
		t.Errorf("59s stale: %v", err)
	}
}

func TestVerify_FutureTimestamp(t *testing.T) {
	at := time.Unix(guideTimestamp, 0)
	v, priv, _ := testVerifier(t, at)
	body := []byte(guideBody)
	// 61 s in the future: rejected.
	req := signedRequest(t, priv, "POST", "/v1/deployments/app-7f3a9c/redeploy", "service=web", body, at.Add(61*time.Second), testNonce)
	if _, err := v.Verify(req, body); !isKind(err, ErrStale) {
		t.Errorf("61s future: error = %v, want ErrStale", err)
	}
	// 59 s in the future: accepted.
	req = signedRequest(t, priv, "POST", "/v1/deployments/app-7f3a9c/redeploy", "service=web", body, at.Add(59*time.Second), "Zx3yQp0mF7aBn2cD9eG5hB")
	if _, err := v.Verify(req, body); err != nil {
		t.Errorf("59s future: %v", err)
	}
}

func TestVerify_NonceFormat(t *testing.T) {
	at := time.Unix(guideTimestamp, 0)
	v, priv, _ := testVerifier(t, at)
	body := []byte(guideBody)
	valid := []string{
		strings.Repeat("a", 16),
		strings.Repeat("b", 64),
		"Zx3yQp0mF7aBn2cD9eG5hA",
		"ABCdef012_-xxxxx",
	}
	for i, nonce := range valid {
		req := signedRequest(t, priv, "POST", "/v1/deployments/app-7f3a9c/redeploy", "service=web", body, at, nonce)
		if _, err := v.Verify(req, body); err != nil {
			t.Errorf("valid nonce %d (%q): %v", i, nonce, err)
		}
	}
	invalid := []string{
		strings.Repeat("a", 15),
		strings.Repeat("b", 65),
		"Zx3yQp0mF7aBn2cD9eG5hA+",
		"Zx3yQp0mF7aBn2cD9eG5hA=",
		"has spaces in it",
	}
	for i, nonce := range invalid {
		req := signedRequest(t, priv, "POST", "/v1/deployments/app-7f3a9c/redeploy", "service=web", body, at, nonce)
		if _, err := v.Verify(req, body); !isKind(err, ErrMalformed) {
			t.Errorf("invalid nonce %d (%q): error = %v, want ErrMalformed", i, nonce, err)
		}
	}
}

func TestVerify_TamperedBodyMethodPathQuery(t *testing.T) {
	at := time.Unix(guideTimestamp, 0)
	v, priv, _ := testVerifier(t, at)
	body := []byte(guideBody)
	req := signedRequest(t, priv, "POST", "/v1/deployments/app-7f3a9c/redeploy", "service=web", body, at, testNonce)

	// Tampered body.
	if _, err := v.Verify(req, []byte(`{"pull":false}`)); !isKind(err, ErrBadSignature) {
		t.Errorf("tampered body: error = %v, want ErrBadSignature", err)
	}
	// Tampered method.
	req.Method = "PUT"
	if _, err := v.Verify(req, body); !isKind(err, ErrBadSignature) {
		t.Errorf("tampered method: error = %v, want ErrBadSignature", err)
	}
	req.Method = "POST"
	// Tampered path.
	req.URL.Path = "/v1/deployments/app-7f3a9c/stop"
	if _, err := v.Verify(req, body); !isKind(err, ErrBadSignature) {
		t.Errorf("tampered path: error = %v, want ErrBadSignature", err)
	}
	req.URL.Path = "/v1/deployments/app-7f3a9c/redeploy"
	// Tampered query.
	req.URL.RawQuery = "service=db"
	if _, err := v.Verify(req, body); !isKind(err, ErrBadSignature) {
		t.Errorf("tampered query: error = %v, want ErrBadSignature", err)
	}
}

func TestVerify_ReplayRejected(t *testing.T) {
	at := time.Unix(guideTimestamp, 0)
	v, priv, _ := testVerifier(t, at)
	body := []byte(guideBody)
	req := signedRequest(t, priv, "POST", "/v1/deployments/app-7f3a9c/redeploy", "service=web", body, at, testNonce)
	if _, err := v.Verify(req, body); err != nil {
		t.Fatalf("first verify: %v", err)
	}
	// Identical second request: the nonce is already recorded.
	req2 := signedRequest(t, priv, "POST", "/v1/deployments/app-7f3a9c/redeploy", "service=web", body, at, testNonce)
	if _, err := v.Verify(req2, body); !isKind(err, ErrReplayed) {
		t.Errorf("replay: error = %v, want ErrReplayed", err)
	}
}

func TestVerify_BadSignatureDoesNotConsumeNonce(t *testing.T) {
	at := time.Unix(guideTimestamp, 0)
	v, priv, _ := testVerifier(t, at)
	body := []byte(guideBody)

	// Attacker sends garbage with the victim's nonce: must fail with
	// BadSignature and must NOT record the nonce.
	evil := signedRequest(t, priv, "POST", "/v1/deployments/app-7f3a9c/redeploy", "service=web", body, at, testNonce)
	evil.Header.Set("X-SCA-Signature", base64.RawURLEncoding.EncodeToString(make([]byte, 64)))
	if _, err := v.Verify(evil, body); !isKind(err, ErrBadSignature) {
		t.Fatalf("garbage signature: error = %v, want ErrBadSignature", err)
	}

	// The genuine request with the same nonce must still succeed.
	good := signedRequest(t, priv, "POST", "/v1/deployments/app-7f3a9c/redeploy", "service=web", body, at, testNonce)
	if _, err := v.Verify(good, body); err != nil {
		t.Errorf("genuine request after garbage: %v", err)
	}
}

func isKind(err error, kind ErrKind) bool {
	ve, ok := err.(*VerifyError)
	return ok && ve.Kind == kind
}
