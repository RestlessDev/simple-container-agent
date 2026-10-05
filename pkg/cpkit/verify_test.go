// SPDX-License-Identifier: Apache-2.0

package cpkit

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func TestAgentVerifier_AcceptsValidSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	lookup := func(id string) (ed25519.PublicKey, bool) {
		if id == "agt_1" {
			return pub, true
		}
		return nil, false
	}
	now := time.Unix(1_700_000_000, 0)
	nonces := NewNonceCache(func() time.Time { return now }, 150*time.Second, 1000)
	v := NewAgentVerifier(lookup, nonces, func() time.Time { return now })

	body := []byte(`{"agent_id":"agt_1","seq":1}`)
	req := httptest.NewRequest(http.MethodPost, "/api/agents/agt_1/heartbeat", strings.NewReader(string(body)))
	sign.Sign(priv, "agt_1", req, body, now, "nonce1234567890123456")

	agentID, err := v.VerifyAgentRequest(req, body)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if agentID != "agt_1" {
		t.Errorf("agentID = %q, want agt_1", agentID)
	}
}

func TestAgentVerifier_RejectsReplay(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	lookup := func(id string) (ed25519.PublicKey, bool) { return pub, id == "agt_1" }
	now := time.Unix(1_700_000_000, 0)
	nonces := NewNonceCache(func() time.Time { return now }, 150*time.Second, 1000)
	v := NewAgentVerifier(lookup, nonces, func() time.Time { return now })

	body := []byte(`{}`)
	req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(string(body)))
	sign.Sign(priv, "agt_1", req, body, now, "nonce1234567890123456")
	if _, err := v.VerifyAgentRequest(req, body); err != nil {
		t.Fatalf("first verify: %v", err)
	}
	// Same nonce again -> replayed.
	req2 := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(string(body)))
	sign.Sign(priv, "agt_1", req2, body, now, "nonce1234567890123456")
	_, err := v.VerifyAgentRequest(req2, body)
	if reason, ok := IsVerifyError(err); !ok || reason != "replayed" {
		t.Fatalf("second verify err = %v, want replayed", err)
	}
}

func TestAgentVerifier_RejectsStaleTimestamp(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	lookup := func(id string) (ed25519.PublicKey, bool) { return pub, id == "agt_1" }
	now := time.Unix(1_700_000_000, 0)
	v := NewAgentVerifier(lookup, NewNonceCache(func() time.Time { return now }, 150*time.Second, 1000), func() time.Time { return now })

	body := []byte(`{}`)
	// Timestamp 10 minutes in the past.
	old := now.Add(-10 * time.Minute)
	req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(string(body)))
	sign.Sign(priv, "agt_1", req, body, old, "nonce1234567890123456")
	_, err := v.VerifyAgentRequest(req, body)
	if reason, ok := IsVerifyError(err); !ok || reason != "stale" {
		t.Fatalf("err = %v, want stale", err)
	}
}

func TestAgentVerifier_RejectsBadSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	lookup := func(id string) (ed25519.PublicKey, bool) { return pub, id == "agt_1" }
	now := time.Unix(1_700_000_000, 0)
	v := NewAgentVerifier(lookup, NewNonceCache(func() time.Time { return now }, 150*time.Second, 1000), func() time.Time { return now })

	body := []byte(`{"a":1}`)
	req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(string(body)))
	sign.Sign(priv, "agt_1", req, body, now, "nonce1234567890123456")
	// Tamper with the body after signing.
	req2 := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(`{"a":2}`))
	req2.Header = req.Header.Clone()
	_, err := v.VerifyAgentRequest(req2, []byte(`{"a":2}`))
	if reason, ok := IsVerifyError(err); !ok || reason != "signature" {
		t.Fatalf("err = %v, want signature", err)
	}
}

func TestAgentVerifier_UnknownAgentIsSignatureError(t *testing.T) {
	lookup := func(id string) (ed25519.PublicKey, bool) { return nil, false }
	now := time.Unix(1_700_000_000, 0)
	v := NewAgentVerifier(lookup, NewNonceCache(func() time.Time { return now }, 150*time.Second, 1000), func() time.Time { return now })
	req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(`{}`))
	req.Header.Set("X-SCA-Key-Id", "agt_unknown")
	req.Header.Set("X-SCA-Timestamp", "1700000000")
	req.Header.Set("X-SCA-Nonce", "nonce1234567890123456")
	req.Header.Set("X-SCA-Signature", base64.RawURLEncoding.EncodeToString(make([]byte, 64)))
	_, err := v.VerifyAgentRequest(req, []byte(`{}`))
	if reason, ok := IsVerifyError(err); !ok || reason != "signature" {
		t.Fatalf("err = %v, want signature", err)
	}
}

func TestAgentVerifier_FutureBeyond60s(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	lookup := func(id string) (ed25519.PublicKey, bool) { return pub, id == "agt_1" }
	now := time.Unix(1_700_000_000, 0)
	v := NewAgentVerifier(lookup, NewNonceCache(func() time.Time { return now }, 150*time.Second, 1000), func() time.Time { return now })

	body := []byte(`{}`)
	future := now.Add(2 * time.Minute) // beyond the +60 s window
	req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(string(body)))
	sign.Sign(priv, "agt_1", req, body, future, "nonce1234567890123456")
	_, err := v.VerifyAgentRequest(req, body)
	if reason, ok := IsVerifyError(err); !ok || reason != "stale" {
		t.Fatalf("err = %v, want stale", err)
	}
}

func TestAgentVerifier_NonceNotRecordedOnBadSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	lookup := func(id string) (ed25519.PublicKey, bool) { return pub, id == "agt_1" }
	now := time.Unix(1_700_000_000, 0)
	nonces := NewNonceCache(func() time.Time { return now }, 150*time.Second, 1000)
	v := NewAgentVerifier(lookup, nonces, func() time.Time { return now })

	body := []byte(`{"a":1}`)
	req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(string(body)))
	sign.Sign(priv, "agt_1", req, body, now, "nonce1234567890123456")
	// Tamper with the body so the signature fails.
	req2 := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(`{"a":2}`))
	req2.Header = req.Header.Clone()
	if _, err := v.VerifyAgentRequest(req2, []byte(`{"a":2}`)); err == nil {
		t.Fatal("expected signature failure")
	}
	// The nonce must NOT be recorded, so a valid request with the same
	// nonce still verifies.
	req3 := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(string(body)))
	sign.Sign(priv, "agt_1", req3, body, now, "nonce1234567890123456")
	if _, err := v.VerifyAgentRequest(req3, body); err != nil {
		t.Fatalf("valid request with same nonce failed: %v", err)
	}
}

func TestAgentVerifier_MissingHeaders(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	v := NewAgentVerifier(func(id string) (ed25519.PublicKey, bool) { return nil, false }, nil, func() time.Time { return now })
	req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(`{}`))
	if _, err := v.VerifyAgentRequest(req, []byte(`{}`)); err == nil {
		t.Fatal("expected error for missing headers")
	}
}

func TestVerifyWebhook_ValidBatch(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	lookup := func(id string) (ed25519.PublicKey, bool) { return pub, id == "agt_1" }
	now := time.Unix(1_700_000_000, 0)
	body, _ := json.Marshal(apitypes.EventBatch{
		AgentID: "agt_1",
		Events:  []apitypes.Event{{Seq: 1, Type: "deployment.created"}},
	})
	req := httptest.NewRequest(http.MethodPost, "/webhook", strings.NewReader(string(body)))
	sign.Sign(priv, "agt_1", req, body, now, "nonce1234567890123456")
	agentID, events, err := VerifyWebhook(req, body, lookup, NewNonceCache(func() time.Time { return now }, 150*time.Second, 1000), now)
	if err != nil {
		t.Fatalf("verify webhook: %v", err)
	}
	if agentID != "agt_1" {
		t.Errorf("agentID = %q", agentID)
	}
	if len(events) != 1 || events[0].Seq != 1 {
		t.Errorf("events = %+v", events)
	}
}

func TestVerifyWebhook_AgentIDMismatch(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	lookup := func(id string) (ed25519.PublicKey, bool) { return pub, id == "agt_1" }
	now := time.Unix(1_700_000_000, 0)
	body, _ := json.Marshal(apitypes.EventBatch{AgentID: "agt_OTHER", Events: []apitypes.Event{}})
	req := httptest.NewRequest(http.MethodPost, "/webhook", strings.NewReader(string(body)))
	sign.Sign(priv, "agt_1", req, body, now, "nonce1234567890123456")
	_, _, err := VerifyWebhook(req, body, lookup, NewNonceCache(func() time.Time { return now }, 150*time.Second, 1000), now)
	if err == nil {
		t.Fatal("expected agent_id mismatch error")
	}
}

func TestSeqDeduper(t *testing.T) {
	d := NewSeqDeduper()
	if d.Seen("agt_1", 1) {
		t.Error("first seq 1 should not be seen")
	}
	if !d.Seen("agt_1", 1) {
		t.Error("second seq 1 should be seen")
	}
	if d.Seen("agt_1", 2) {
		t.Error("seq 2 should not be seen")
	}
	if d.Seen("agt_2", 1) {
		t.Error("different agent seq 1 should not be seen")
	}
}
