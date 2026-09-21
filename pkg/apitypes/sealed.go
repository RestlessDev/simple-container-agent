// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"encoding/json"
	"errors"
)

// SealedValue is an HPKE-encrypted value (guide §8.1): {v, enc, ct}, all
// base64url without padding. It marshals as an object and unmarshals from
// an object or from a JSON string containing the compact object form.
type SealedValue struct {
	V   int    `json:"v"`
	Enc string `json:"enc"`
	CT  string `json:"ct"`
}

// IsZero reports whether the value is the zero SealedValue.
func (s SealedValue) IsZero() bool { return s.V == 0 && s.Enc == "" && s.CT == "" }

// MarshalJSON emits the object form.
func (s SealedValue) MarshalJSON() ([]byte, error) {
	type alias SealedValue
	return json.Marshal(alias(s))
}

// UnmarshalJSON accepts an object or a JSON string containing the compact
// object form; null and anything else are rejected.
func (s *SealedValue) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		return errors.New("apitypes: sealed value cannot be null")
	}
	if len(b) > 0 && b[0] == '"' {
		var str string
		if err := json.Unmarshal(b, &str); err != nil {
			return err
		}
		return json.Unmarshal([]byte(str), (*alias)(s))
	}
	type alias SealedValue
	return json.Unmarshal(b, (*alias)(s))
}

type alias SealedValue
