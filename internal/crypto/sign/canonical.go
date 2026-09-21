// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"crypto/sha256"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// CanonicalRequest builds the canonical string that is signed and verified
// (guide §7.2): seven lines joined with \n, no trailing newline:
//
//	SCA-ED25519-V1
//	<METHOD>                    upper-case
//	<path>                      exactly as sent, still percent-encoded
//	<query>                     pairs sorted by key then value, form-encoded; empty line if none
//	<timestamp>                 decimal unix seconds
//	<nonce>
//	<hex(sha256(body))>         lower-case hex; sha256 of the empty string for no body
func CanonicalRequest(method, escapedPath, rawQuery string, ts int64, nonce string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(fmt.Sprintf("SCA-ED25519-V1\n%s\n%s\n%s\n%d\n%s\n%x",
		strings.ToUpper(method), escapedPath, canonicalQuery(rawQuery), ts, nonce, sum))
}

// canonicalQuery re-encodes rawQuery with the pairs sorted by key then
// value (guide §7.2; the Python reference signer sorts the parse_qsl list,
// which is key-then-value). Encoding is standard form encoding: space as
// '+', reserved characters percent-encoded with upper-case hex — the same
// escaping url.Values.Encode() uses)Skip.
func canonicalQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	vals, _ := url.ParseQuery(rawQuery)
	pairs := make([][2]string, 0, len(vals))
	for k, vs := range vals {
		for _, v := range vs {
			pairs = append(pairs, [2]string{k, v})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i][0] != pairs[j][0] {
			return pairs[i][0] < pairs[j][0]
		}
		return pairs[i][1] < pairs[j][1]
	})
	var sb strings.Builder
	for i, p := range pairs {
		if i > 0 {
			sb.WriteByte('&')
		}
		sb.WriteString(url.QueryEscape(p[0]))
		sb.WriteByte('=')
		sb.WriteString(url.QueryEscape(p[1]))
	}
	return sb.String()
}
