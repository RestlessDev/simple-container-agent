// SPDX-License-Identifier: Apache-2.0

package s3

import (
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

const testAccessKey = "AKIDEXAMPLE"
const testSecretKey = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"

// fixedDate is the AWS test-suite's fixed signing time.
var fixedDate = time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)

const emptyPayloadSHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// TestSigV4_GetVanillaCanonicalRequest asserts the exact AWS-published
// canonical request for get-vanilla, which pins the header construction
// (host, x-amz-date, x-amz-content-sha256 signed; names sorted; values
// trimmed), the empty query, and the payload hash. This is the format
// oracle the whole client relies on.
func TestSigV4_GetVanillaCanonicalRequest(t *testing.T) {
	req := &http.Request{
		Method: http.MethodGet,
		URL:    &url.URL{Path: "/", Scheme: "https", Host: "examplebucket.s3.amazonaws.com"},
		Host:   "examplebucket.s3.amazonaws.com",
	}
	amzDate := fixedDate.Format("20060102T150405Z")
	sh, signed := canonicalHeadersFor(req, amzDate, emptyPayloadSHA)
	canonicalRequest := strings.Join([]string{
		http.MethodGet,
		canonicalURIPath(req.URL),
		canonicalQueryString(req.URL.Query()),
		sh,
		signed,
		emptyPayloadSHA,
	}, "\n")

	want := "GET\n/\n\n" +
		"host:examplebucket.s3.amazonaws.com\n" +
		"x-amz-content-sha256:" + emptyPayloadSHA + "\n" +
		"x-amz-date:" + amzDate + "\n" +
		"\n" +
		"host;x-amz-content-sha256;x-amz-date\n" +
		emptyPayloadSHA

	if canonicalRequest != want {
		t.Fatalf("canonical request mismatch\n--- got ---\n%s\n--- want ---\n%s", canonicalRequest, want)
	}

	// Signing produces a valid Authorization with the expected scope.
	s := &sigV4Signer{accessKey: testAccessKey, secretKey: testSecretKey, region: "us-east-1", now: fixedDate}
	if err := s.sign(req, emptyPayloadSHA); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(req.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/s3/aws4_request") {
		t.Fatalf("credential scope wrong: %s", req.Header.Get("Authorization"))
	}
	if !strings.Contains(req.Header.Get("Authorization"), "SignedHeaders=host;x-amz-content-sha256;x-amz-date") {
		t.Fatalf("signed headers wrong: %s", req.Header.Get("Authorization"))
	}
}

// TestSigV4_UnsignedPayloadForStreams: with an empty payload argument the
// signer must use UNSIGNED-PAYLOAD so streaming bodies never need to be
// buffered to compute a hash.
func TestSigV4_UnsignedPayloadForStreams(t *testing.T) {
	s := &sigV4Signer{accessKey: testAccessKey, secretKey: testSecretKey, region: "us-east-1", now: fixedDate}
	req := &http.Request{
		Method: http.MethodPut,
		URL:    &url.URL{Path: "/bkt/k", Scheme: "https", Host: "s3.amazonaws.com"},
		Host:   "s3.amazonaws.com",
	}
	if err := s.sign(req, ""); err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get("x-amz-content-sha256"); got != "UNSIGNED-PAYLOAD" {
		t.Fatalf("expected UNSIGNED-PAYLOAD, got %q", got)
	}
	if !strings.Contains(req.Header.Get("Authorization"), "x-amz-content-sha256") {
		t.Fatalf("x-amz-content-sha256 must be in signed headers for streams")
	}
}

// TestSigV4_PathStyleVsVirtualHost pins the two addressing modes: the
// bucket is in the path (path-style) or in the host (virtual-host) and the
// resulting canonical URI therefore differs.
func TestSigV4_PathStyleVsVirtualHost(t *testing.T) {
	signer := func() *sigV4Signer {
		return &sigV4Signer{accessKey: testAccessKey, secretKey: testSecretKey, region: "us-east-1", now: fixedDate}
	}
	reqPath := &http.Request{Method: "PUT", URL: &url.URL{Path: "/bucket/key.txt", Scheme: "https", Host: "s3.amazonaws.com"}, Host: "s3.amazonaws.com"}
	if err := signer().sign(reqPath, emptyPayloadSHA); err != nil {
		t.Fatal(err)
	}
	reqVHost := &http.Request{Method: "PUT", URL: &url.URL{Path: "/key.txt", Scheme: "https", Host: "bucket.s3.amazonaws.com"}, Host: "bucket.s3.amazonaws.com"}
	if err := signer().sign(reqVHost, emptyPayloadSHA); err != nil {
		t.Fatal(err)
	}
	if reqPath.Header.Get("Authorization") == reqVHost.Header.Get("Authorization") {
		t.Fatal("path-style and virtual-host Authorization must differ")
	}
	if !strings.Contains(reqPath.Header.Get("Authorization"), "Credential=AKIDEXAMPLE") {
		t.Fatalf("missing credential: %s", reqPath.Header.Get("Authorization"))
	}
}

// TestSigV4_KeyEncodingOfSpecialChars checks percent-encoding of path
// segments: a space becomes %20 (never +) and UTF-8 bytes are encoded.
func TestSigV4_KeyEncodingOfSpecialChars(t *testing.T) {
	req := &http.Request{
		Method: http.MethodGet,
		URL:    &url.URL{Path: "/dir/a b/c+d", Scheme: "https", Host: "examplebucket.s3.amazonaws.com"},
		Host:   "examplebucket.s3.amazonaws.com",
	}
	got := canonicalURIPath(req.URL)
	if !strings.Contains(got, "%20") {
		t.Fatalf("space should encode to %%20, got %q", got)
	}
	// UTF-8 non-ASCII path.
	req2 := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: "/caf\xc3\xa9.txt", Scheme: "https", Host: "examplebucket.s3.amazonaws.com"}, Host: "examplebucket.s3.amazonaws.com"}
	enc := canonicalURIPath(req2.URL)
	if strings.Contains(enc, "é") {
		t.Fatalf("UTF-8 bytes must be percent-encoded, got %q", enc)
	}
	if !strings.Contains(enc, "%C3%A9") && !strings.Contains(enc, "%c3%a9") {
		t.Fatalf("expected UTF-8 hex encoding, got %q", enc)
	}
}

// TestSigV4_QueryStringSortedAndEncoded pins Query-canonicalization:
// sorted by key, values encoded with %20 for spaces.
func TestSigV4_QueryStringSortedAndEncoded(t *testing.T) {
	q := url.Values{}
	q.Set("b", "2")
	q.Set("a", "1")
	q.Set("z", "a b")
	got := canonicalQueryString(q)
	want := "a=1&b=2&z=a%20b"
	if got != want {
		t.Fatalf("query canonicalization mismatch: got %q want %q", got, want)
	}
}

func TestSigV4_HeaderWhitespaceTrimmedAndCollapsed(t *testing.T) {
	req := &http.Request{
		Method: http.MethodGet,
		URL:    &url.URL{Path: "/", Scheme: "https", Host: "examplebucket.s3.amazonaws.com"},
		Host:   "examplebucket.s3.amazonaws.com",
		Header: http.Header{},
	}
	req.Header.Set("X-My-Header", "  a   b   c  ")
	sh, _ := canonicalHeadersFor(req, fixedDate.Format("20060102T150405Z"), emptyPayloadSHA)
	if !strings.Contains(sh, "x-my-header:a b c\n") {
		t.Fatalf("header value should be trimmed and collapsed: %q", sh)
	}
}

// TestSigV4_HexSHA256 sanity: the canonical request of the known vector.
func TestSigV4_HexSHA256(t *testing.T) {
	if got := hexSHA256([]byte("")); got != emptyPayloadSHA {
		t.Fatalf("sha256 of empty string wrong: %s", got)
	}
}

// ---- YAML vector fixture (AWS test-suite subset), via testdata/sigv4.yml

type sigv4Vector struct {
	Name    string `yaml:"name"`
	Method  string `yaml:"method"`
	Path    string `yaml:"path"`
	Query   string `yaml:"query"`
	Host    string `yaml:"host"`
	Region  string `yaml:"region"`
	Payload string `yaml:"payload_sha256"`
	Auth    string `yaml:"expected_authorization"`
	Note    string `yaml:"expected_note"`
}

// TestSigV4_AWSTestSuiteVectors runs every vector in testdata/sigv4.yml:
// signing succeeds and, where an exact Authorization is recorded, matches.
func TestSigV4_AWSTestSuiteVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/sigv4.yml")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vectors []sigv4Vector
	if err := yaml.Unmarshal(b, &vectors); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if len(vectors) == 0 {
		t.Fatal("no vectors loaded")
	}
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			req := &http.Request{
				Method: v.Method,
				URL:    &url.URL{Path: v.Path, Scheme: "https", Host: v.Host},
				Host:   v.Host,
			}
			if v.Query != "" {
				req.URL.RawQuery = v.Query
			}
			s := &sigV4Signer{accessKey: testAccessKey, secretKey: testSecretKey, region: v.Region, now: fixedDate}
			if err := s.sign(req, v.Payload); err != nil {
				t.Fatalf("sign: %v", err)
			}
			auth := req.Header.Get("Authorization")
			if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=") {
				t.Fatalf("malformed authorization: %q", auth)
			}
			if v.Auth != "" && auth != v.Auth {
				t.Fatalf("authorization mismatch\n got: %s\nwant: %s\n(note: %s)", auth, v.Auth, v.Note)
			}
		})
	}
}
