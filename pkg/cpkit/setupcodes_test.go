// SPDX-License-Identifier: Apache-2.0

package cpkit

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func TestSetupCode_FormatIsSca1Base64URLJSON(t *testing.T) {
	clk := func() time.Time { return time.Unix(1_700_000_000, 0) }
	codes := NewMemorySetupCodes(clk, testutil.SeededRand(1))
	code, exp, err := codes.Issue(context.Background(), IssueOptions{
		BaseURL:    "https://cp.example.com",
		TLSPin:     "sha256:41ab",
		Labels:     map[string]string{"env": "prod"},
		MinVersion: "1.2.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(code, "sca1.") {
		t.Fatalf("code %q does not start with sca1.", code)
	}
	payload := code[len("sca1."):]
	if strings.ContainsAny(payload, "=+/") {
		t.Fatalf("code payload has padding or non-url chars: %q", payload)
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		t.Fatalf("payload not base64url: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("payload not JSON: %v", err)
	}
	for _, k := range []string{"u", "t", "p", "l", "v"} {
		if _, ok := obj[k]; !ok {
			t.Errorf("payload missing key %q: %v", k, obj)
		}
	}
	if len(obj) != 5 {
		t.Errorf("payload has %d keys, want exactly 5: %v", len(obj), obj)
	}
	if exp != clk().Add(DefaultSetupCodeTTL) {
		t.Errorf("exp = %v, want %v", exp, clk().Add(DefaultSetupCodeTTL))
	}
}

func TestSetupCode_TokenIs256BitsAndUnique(t *testing.T) {
	codes := NewMemorySetupCodes(func() time.Time { return time.Unix(1_700_000_000, 0) }, testutil.SeededRand(1))
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		code, _, err := codes.Issue(context.Background(), IssueOptions{BaseURL: "https://cp.example.com"})
		if err != nil {
			t.Fatal(err)
		}
		dec, err := apitypes.DecodeSetupCode(code)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := base64.RawURLEncoding.DecodeString(dec.Token)
		if err != nil {
			t.Fatalf("token not base64url: %v", err)
		}
		if len(raw) != 32 {
			t.Errorf("token is %d bytes, want 32 (256 bits)", len(raw))
		}
		if seen[dec.Token] {
			t.Errorf("duplicate token %q", dec.Token)
		}
		seen[dec.Token] = true
	}
}

func TestSetupCode_StoresOnlySHA256OfToken(t *testing.T) {
	codes := NewMemorySetupCodes(func() time.Time { return time.Unix(1_700_000_000, 0) }, testutil.SeededRand(1))
	code, _, err := codes.Issue(context.Background(), IssueOptions{BaseURL: "https://cp.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	dec, _ := apitypes.DecodeSetupCode(code)
	m := codes.(*memorySetupCodes)
	m.mu.Lock()
	defer m.mu.Unlock()
	for hash, rec := range m.codes {
		if strings.Contains(hash, dec.Token) {
			t.Errorf("store key contains the plaintext token")
		}
		if rec.hash != hash {
			t.Errorf("record hash %q != key %q", rec.hash, hash)
		}
		sum := sha256.Sum256([]byte(dec.Token))
		if hash != hex.EncodeToString(sum[:]) {
			t.Errorf("store key %q != sha256(token)", hash)
		}
	}
}

func TestSetupCode_SingleUse(t *testing.T) {
	codes := NewMemorySetupCodes(func() time.Time { return time.Unix(1_700_000_000, 0) }, testutil.SeededRand(1))
	code, _, err := codes.Issue(context.Background(), IssueOptions{BaseURL: "https://cp.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	dec, _ := apitypes.DecodeSetupCode(code)
	if _, err := codes.Consume(context.Background(), dec.Token); err != nil {
		t.Fatalf("first consume: %v", err)
	}
	if _, err := codes.Consume(context.Background(), dec.Token); !errors.Is(err, ErrBadToken) {
		t.Fatalf("second consume = %v, want ErrBadToken", err)
	}
}

func TestSetupCode_DefaultExpiryOneHour(t *testing.T) {
	clk := func() time.Time { return time.Unix(1_700_000_000, 0) }
	codes := NewMemorySetupCodes(clk, testutil.SeededRand(1))
	_, exp, err := codes.Issue(context.Background(), IssueOptions{BaseURL: "https://cp.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if exp.Sub(clk()) != time.Hour {
		t.Errorf("expiry = %v, want 1h", exp.Sub(clk()))
	}
}

func TestSetupCode_Expires(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	clk := func() time.Time { return now }
	codes := NewMemorySetupCodes(clk, testutil.SeededRand(1))
	code, _, err := codes.Issue(context.Background(), IssueOptions{BaseURL: "https://cp.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	dec, _ := apitypes.DecodeSetupCode(code)
	now = now.Add(2 * time.Hour) // past the 1h default
	if _, err := codes.Consume(context.Background(), dec.Token); !errors.Is(err, ErrBadToken) {
		t.Fatalf("consume after expiry = %v, want ErrBadToken", err)
	}
}

func TestSetupCode_UnknownExpiredUsedIdenticalError(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	clk := func() time.Time { return now }
	codes := NewMemorySetupCodes(clk, testutil.SeededRand(1))
	code, _, err := codes.Issue(context.Background(), IssueOptions{BaseURL: "https://cp.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	dec, _ := apitypes.DecodeSetupCode(code)

	// Used.
	if _, err := codes.Consume(context.Background(), dec.Token); err != nil {
		t.Fatal(err)
	}
	_, usedErr := codes.Consume(context.Background(), dec.Token)

	// Unknown.
	_, unknownErr := codes.Consume(context.Background(), "not-a-real-token")

	// Expired.
	code2, _, _ := codes.Issue(context.Background(), IssueOptions{BaseURL: "https://cp.example.com"})
	dec2, _ := apitypes.DecodeSetupCode(code2)
	now = now.Add(2 * time.Hour)
	_, expiredErr := codes.Consume(context.Background(), dec2.Token)

	if !errors.Is(usedErr, ErrBadToken) || !errors.Is(unknownErr, ErrBadToken) || !errors.Is(expiredErr, ErrBadToken) {
		t.Fatalf("all three must be ErrBadToken: used=%v unknown=%v expired=%v", usedErr, unknownErr, expiredErr)
	}
	if usedErr.Error() != unknownErr.Error() || usedErr.Error() != expiredErr.Error() {
		t.Errorf("errors differ: used=%q unknown=%q expired=%q", usedErr, unknownErr, expiredErr)
	}
}
