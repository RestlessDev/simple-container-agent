// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

// SetupCode is the decoded form of a setup code (guide §5.1): the literal
// prefix `sca1.` followed by base64url (no padding) of this JSON object.
// The JSON keys are the short u,t,p,l,v; the Go field names are long.
type SetupCode struct {
	URL        string            `json:"u"`           // CP base URL, HTTPS
	Token      string            `json:"t"`           // one-time bootstrap token, 256 bits
	Pin        string            `json:"p,omitempty"` // SPKI SHA-256 pin, sha256:<hex>
	Labels     map[string]string `json:"l,omitempty"` // labels
	MinVersion string            `json:"v,omitempty"` // minimum agent version
}

// EncodeSetupCode renders c as a setup code string.
func EncodeSetupCode(c SetupCode) (string, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return "sca1." + base64.RawURLEncoding.EncodeToString(b), nil
}

// DecodeSetupCode parses a setup code string. A missing or other prefix,
// padding characters, non-JSON, and a missing u or t are all rejected.
func DecodeSetupCode(s string) (SetupCode, error) {
	if !strings.HasPrefix(s, "sca1.") {
		return SetupCode{}, errors.New("apitypes: setup code must start with sca1")
	}
	raw := s[len("sca1."):]
	if strings.ContainsAny(raw, "=+/") {
		return SetupCode{}, errors.New("apitypes: setup code must be unpadded base64url")
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return SetupCode{}, errors.New("apitypes: setup code is not valid base64url")
	}
	var c SetupCode
	if err := json.Unmarshal(b, &c); err != nil {
		return SetupCode{}, errors.New("apitypes: setup code payload is not valid JSON")
	}
	if c.URL == "" {
		return SetupCode{}, errors.New("apitypes: setup code is missing u")
	}
	if c.Token == "" {
		return SetupCode{}, errors.New("apitypes: setup code is missing t")
	}
	return c, nil
}

var sha256PinPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Validate checks the setup code fields: u is an https URL, t is at least
// 43 chars of [A-Za-z0-9_-] (256 bits of randomness), p is empty or
// sha256:<64 hex>.
func (c SetupCode) Validate() error {
	var ve ValidationError
	if !strings.HasPrefix(c.URL, "https://") {
		ve.add("u", "must be an https URL")
	}
	if len(c.Token) < 43 {
		ve.add("t", "must be at least 43 chars of [A-Za-z0-9_-]")
	}
	if c.Pin != "" && !sha256PinPattern.MatchString(c.Pin) {
		ve.add("p", "must be sha256:<64 hex>")
	}
	if len(ve.Fields) == 0 {
		return nil
	}
	return &ve
}
