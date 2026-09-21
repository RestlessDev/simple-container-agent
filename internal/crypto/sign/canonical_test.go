// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

// TestCanonicalRequest_KnownAnswer loads testdata/vector.json — produced by
// testdata/make_vector.py with Python's cryptography library, NOT by this
// Go code — and requires Sign to reproduce the signature exactly and
// Verify to accept it.
func TestCanonicalRequest_KnownAnswer(t *testing.T) {
	v := loadVector(t, "vector.json")
	body, err := base64.StdEncoding.DecodeString(v.BodyB64)
	if err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if len(body) != v.BodyLen {
		t.Fatalf("body length = %d, want %d", len(body), v.BodyLen)
	}
	seed, err := hex.DecodeString(v.SeedHex)
	if err != nil {
		t.Fatalf("decode seed: %v", err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	if got := base64.StdEncoding.EncodeToString(pub); got != v.PublicKeyB64 {
		t.Fatalf("public key = %s, want %s", got, v.PublicKeyB64)
	}

	canon := CanonicalRequest(v.Method, v.Path, v.RawQuery, v.Timestamp, v.Nonce, body)
	if string(canon) != v.Canonical {
		t.Errorf("canonical string:\n%q\nwant:\n%q", canon, v.Canonical)
	}

	req, err := http.NewRequest(v.Method, "https://agent.example.com"+v.Path+"?"+v.RawQuery, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	Sign(priv, "k1", req, body, time.Unix(v.Timestamp, 0), v.Nonce)
	if got := req.Header.Get("X-SCA-Signature"); got != v.SignatureB64u {
		t.Errorf("X-SCA-Signature = %s, want %s", got, v.SignatureB64u)
	}

	clk := sys.NewFakeClock(time.Unix(v.Timestamp, 0))
	ver := &Verifier{
		Keys:   NewKeySet(PinnedKey{ID: "k1", Pub: pub, Role: RoleAdmin}),
		Clock:  clk,
		Nonces: NewNonceCache(clk, DefaultNonceTTL, 1000),
		Window: DefaultWindow,
	}
	if _, err := ver.Verify(req, body); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestCanonicalRequest_QuerySorted(t *testing.T) {
	canon := CanonicalRequest("GET", "/v1/deployments", "b=2&a=1&a=0", 1, "Zx3yQp0mF7aBn2cD9eG5hA", nil)
	lines := strings.Split(string(canon), "\n")
	if lines[3] != "a=0&a=1&b=2" {
		t.Errorf("query line = %q, want a=0&a=1&b=2", lines[3])
	}
}

func TestCanonicalRequest_QueryEncodesLikeFormEncoding(t *testing.T) {
	// Space becomes +, reserved characters percent-encoded with upper-case
	// hex (guide §7.2: Go's url.Values.Encode() is the reference). A '+'
	// in the raw query decodes to a space and re-encodes as '+'.
	canon := CanonicalRequest("GET", "/v1/deployments", "q=hello world&x=a/b&y=a+b", 1, "Zx3yQp0mF7aBn2cD9eG5hA", nil)
	lines := strings.Split(string(canon), "\n")
	if lines[3] != "q=hello+world&x=a%2Fb&y=a+b" {
		t.Errorf("query line = %q, want q=hello+world&x=a%%2Fb&y=a+b", lines[3])
	}
}

func TestCanonicalRequest_NoQueryHasEmptyLine(t *testing.T) {
	canon := CanonicalRequest("GET", "/v1/deployments", "", 1, "Zx3yQp0mF7aBn2cD9eG5hA", nil)
	lines := strings.Split(string(canon), "\n")
	if len(lines) != 7 {
		t.Fatalf("canonical string has %d lines, want 7", len(lines))
	}
	if lines[3] != "" {
		t.Errorf("query line = %q, want empty", lines[3])
	}
}

func TestCanonicalRequest_EmptyBodyHash(t *testing.T) {
	canon := CanonicalRequest("GET", "/v1/deployments", "", 1, "Zx3yQp0mF7aBn2cD9eG5hA", nil)
	lines := strings.Split(string(canon), "\n")
	if lines[6] != emptyBodySHA256 {
		t.Errorf("hash line = %q, want %s", lines[6], emptyBodySHA256)
	}
}

func TestCanonicalRequest_UsesEscapedPath(t *testing.T) {
	// A path with %2F must not be decoded.
	canon := CanonicalRequest("GET", "/v1/hostnames/a%2Fb", "", 1, "Zx3yQp0mF7aBn2cD9eG5hA", nil)
	lines := strings.Split(string(canon), "\n")
	if lines[2] != "/v1/hostnames/a%2Fb" {
		t.Errorf("path line = %q, want /v1/hostnames/a%%2Fb", lines[2])
	}
}

func TestCanonicalRequest_MethodUpperCased(t *testing.T) {
	canon := CanonicalRequest("post", "/v1/deployments", "", 1, "Zx3yQp0mF7aBn2cD9eG5hA", nil)
	lines := strings.Split(string(canon), "\n")
	if lines[1] != "POST" {
		t.Errorf("method line = %q, want POST", lines[1])
	}
}
