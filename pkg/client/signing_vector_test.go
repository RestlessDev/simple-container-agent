// SPDX-License-Identifier: Apache-2.0

package client_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
)

// TestGuide_SigningVectorMatchesSignPackage reproduces the verifiable test
// vector in the API guide §7.2 (spec/api-documentation.md) and asserts the
// sign package reproduces the exact X-SCA-Signature the guide documents.
//
// The guide's spin: Ed25519 private-key seed = the 32 bytes 00 01 02 ... 1f;
// request POST /v1/deployments/app-7f3a9c/redeploy?service=web with body
// {"pull":true} (13 bytes), timestamp 1789946012, nonce Zx3yQp0mF7aBn2cD9eG5hA.
func TestGuide_SigningVectorMatchesSignPackage(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	body := []byte(`{"pull":true}`) // 13 bytes

	req := &http.Request{
		Method: "POST",
		URL:    &url.URL{Path: "/v1/deployments/app-7f3a9c/redeploy", RawQuery: "service=web"},
		Header: make(http.Header),
	}

	// The guide §7.2 canonical string:
	//
	//	SCA-ED25519-V1
	//	POST
	//	/v1/deployments/app-7f3a9c/redeploy
	//	service=web
	//	1789946012
	//	Zx3yQp0mF7aBn2cD9eG5hA
	//	8081cbce3f652737d5e9f39909f08a109cb4d6f80e954d3538c608d58811952f
	//
	// which hashes to the body's sha256. Assert the hash line matches so a
	// change to CanonicalRequest (ordering, escaping, trailing newline) is
	// caught independently of the signature.
	wantHash := "8081cbce3f652737d5e9f39909f08a109cb4d6f80e954d3538c608d58811952f"
	canon := sign.CanonicalRequest(req.Method, req.URL.EscapedPath(), req.URL.RawQuery,
		int64(1789946012), "Zx3yQp0mF7aBn2cD9eG5hA", body)
	gotHash := catchLine(string(canon), 7)
	if gotHash != wantHash {
		t.Fatalf("canonical body hash mismatch:\n got  %s\n want %s\ncanonical:\n%s", gotHash, wantHash, canon)
	}

	ts := time.Unix(1789946012, 0)
	nonce := "Zx3yQp0mF7aBn2cD9eG5hA"
	sign.Sign(priv, "k1", req, body, ts, nonce)

	wantSig := "JpNB-aqKlYn_Ws_8Uo8Mfz8j2LS-siKCTk_5ZxDQ8AUFfUVkpGfC6lcV_cghM56B0LwQ1-DOQUnAc35Sl6j-AA"
	if got := req.Header.Get("X-SCA-Signature"); got != wantSig {
		t.Fatalf("X-SCA-Signature mismatch:\n got  %s\n want %s", got, wantSig)
	}

	// Sanity: the public key in the guide is A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=
	wantPub := "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg="
	if got := base64.StdEncoding.EncodeToString(pub); got != wantPub {
		t.Fatalf("public key mismatch:\n got  %s\n want %s", got, wantPub)
	}
}

// catchLine returns the n-th line (1-based) of s stripped of whitespace.
func catchLine(s string, n int) string {
	line := 0
	for i := 0; i < len(s); i++ {
		if line == n-1 {
			j := i
			for j < len(s) && s[j] != '\n' {
				j++
			}
			return s[i:j]
		}
		if s[i] == '\n' {
			line++
		}
	}
	return ""
}
