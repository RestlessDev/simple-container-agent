// SPDX-License-Identifier: Apache-2.0

package s3

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// SigV4 signs AWS Signature Version 4 requests by hand (no AWS SDK),
// following https://docs.aws.amazon.com/IAM/latest/UserGuide/signed-requests.html
// and mirrored by the AWS published test-vector suite (testdata/).
const (
	sigV4Algorithm  = "AWS4-HMAC-SHA256"
	sigV4Service    = "s3"
	sigV4Terminator = "aws4_request"
	unsignedPayload = "UNSIGNED-PAYLOAD"
)

type sigV4Signer struct {
	accessKey string
	secretKey string
	region    string
	now       time.Time
}

// sign adds the Authorization header to req per SigV4. If payloadSHA256 is
// empty, the header x-amz-content-sha256 is set to UNSIGNED-PAYLOAD (used
// for streamed/multipart bodies whose bytes are not available up front).
// The body must be signable without reading it (a streaming body reader so
// re-signing on retry does not consume it), which is why we use either an
// explicit contentSHA or UNSIGNED-PAYLOAD.
func (s *sigV4Signer) sign(req *http.Request, payloadSHA256 string) error {
	if payloadSHA256 == "" {
		payloadSHA256 = unsignedPayload
	}
	if req.Header == nil {
		req.Header = make(http.Header)
	}

	amzDate := s.now.UTC().Format("20060102T150405Z")
	dateStamp := s.now.UTC().Format("20060102")

	// Canonical headers: sorted, lower-cased names; values trimmed with
	// inner whitespace collapsed; host, x-amz-date and
	// x-amz-content-sha256 always signed.
	canonicalHeaders, signedHeaders := canonicalHeadersFor(req, amzDate, payloadSHA256)

	canonicalURI := canonicalURIPath(req.URL)
	canonicalQuery := canonicalQueryString(req.URL.Query())

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		payloadSHA256,
	}, "\n")

	scope := strings.Join([]string{dateStamp, s.region, sigV4Service, sigV4Terminator}, "/")
	stringToSign := strings.Join([]string{
		sigV4Algorithm,
		amzDate,
		scope,
		hexSHA256([]byte(canonicalRequest)),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+s.secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(s.region))
	kService := hmacSHA256(kRegion, []byte(sigV4Service))
	kSigning := hmacSHA256(kService, []byte(sigV4Terminator))
	signature := hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))

	// x-amz-date and x-amz-content-sha256 must be sent as headers even
	// though they are not explicitly set by the caller.
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadSHA256)

	auth := fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		sigV4Algorithm, s.accessKey, scope, signedHeaders, signature)
	req.Header.Set("Authorization", auth)
	return nil
}

// canonicalHeadersFor returns the canonical headers block (name:value\n...)
// and the signed-headers list (name;name;...). It lower-cases names, trims
// and collapses whitespace in values, and always signs host, x-amz-date and
// x-amz-content-sha256.
func canonicalHeadersFor(req *http.Request, amzDate, payloadSHA256 string) (string, string) {
	// Seed the always-signed headers.
	vals := map[string][]string{
		"host":                 {req.Host},
		"x-amz-date":           {amzDate},
		"x-amz-content-sha256": {payloadSHA256},
	}
	for k, v := range req.Header {
		// A retried request still carries the headers of its first attempt.
		switch n := strings.ToLower(k); n {
		case "authorization", "x-amz-date", "x-amz-content-sha256":
		default:
			vals[n] = v
		}
	}
	names := make([]string, 0, len(vals))
	for n := range vals {
		names = append(names, n)
	}
	sort.Strings(names)

	var b strings.Builder
	signed := make([]string, 0, len(names))
	for _, n := range names {
		trimmed := strings.Join(vals[n], ",")
		trimmed = collapseWS(trimmed)
		fmt.Fprintf(&b, "%s:%s\n", n, trimmed)
		signed = append(signed, n)
	}
	return b.String(), strings.Join(signed, ";")
}

// canonicalQueryString sorts query keys, percent-encodes values with %20
// for spaces (not +), and keeps the raw (already-encoded) key bytes
// sorted by their raw value as SigV4 requires.
func canonicalQueryString(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var pairs []string
	for _, k := range keys {
		vs := q[k]
		sort.Strings(vs) // multiple values sorted
		for _, v := range vs {
			pairs = append(pairs, encodeURIComponent(k)+"="+encodeURIComponent(v))
		}
	}
	return strings.Join(pairs, "&")
}

// canonicalURIPath percent-encodes the path; '/' is not encoded, and every
// segment is re-encoded so already-encoded input is not double-encoded
// (we treat the path as already-encoded by net/url, so we just ensure the
// required encoding of reserved characters that SigV4 demands).
func canonicalURIPath(u *url.URL) string {
	if u.Path == "" {
		return "/"
	}
	segments := strings.Split(u.EscapedPath(), "/")
	for i, s := range segments {
		segments[i] = encodePathSegment(s)
	}
	return strings.Join(segments, "/")
}

func encodePathSegment(s string) string {
	// SigV4: percent-encode everything except unreserved and '/'. net/url
	// already encoded the path; we must not double-encode %xx.
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b.WriteByte(c)
			b.WriteByte(s[i+1])
			b.WriteByte(s[i+2])
			i += 2
		case isUnreserved(c):
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteString(hexEncodeByte(c))
		}
	}
	return b.String()
}

// encodeURIComponent encodes a query key or value per SigV4: unreserved
// pass through, everything else is %XX (spaces become %20, never +).
func encodeURIComponent(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isUnreserved(c) {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteString(hexEncodeByte(c))
		}
	}
	return b.String()
}

func isUnreserved(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
		c == '-' || c == '_' || c == '.' || c == '~'
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func hexEncodeByte(c byte) string {
	const hexDigits = "0123456789ABCDEF"
	h := []byte{hexDigits[c>>4], hexDigits[c&0xf]}
	return string(h[:])
}

// collapseWS trims surrounding space and collapses runs of inner space into
// single spaces (SigV4 canonical-header value rule).
func collapseWS(s string) string {
	s = strings.TrimSpace(s)
	return strings.Join(strings.Fields(s), " ")
}

func hexSHA256(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write(data)
	return h.Sum(nil)
}
